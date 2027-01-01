"""Import preview and confirmation for accounts (with optional stored passwords)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from ..repositories import AccountRepository
from ..services import import_service, session_service
from ..services.errors import AmmError, ValidationError
from ..web import UNLOCKED, UNLOCKED_CSRF, flash_redirect, get_db, get_state, render

router = APIRouter(prefix="/import")


def _page(
    request: Request, db: Session, *, preview=None, token=None, error: str = "", status: int = 200
) -> HTMLResponse:
    return render(
        request,
        "imports.html",
        {"preview": preview, "token": token, "error": error},
        db=db,
        status_code=status,
    )


@router.get("", response_class=HTMLResponse, dependencies=UNLOCKED)
async def import_page(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    return _page(request, db)


async def _upload_text(raw) -> tuple[str, str]:
    """Returns (text, filename) from a multipart 'file' upload or a 'content' textarea."""
    upload = raw.get("file")
    if upload is not None and hasattr(upload, "read") and getattr(upload, "filename", ""):
        data = await upload.read()
        return import_service.decode_upload(data), str(upload.filename)
    content = str(raw.get("content") or "")
    if not content.strip():
        raise ValidationError("Choose a .csv, .txt or .json file or paste its contents.")
    if len(content.encode("utf-8")) > import_service.MAX_IMPORT_BYTES:
        raise ValidationError("Pasted content is too large.")
    return content, ""


@router.post("/accounts", response_class=HTMLResponse, dependencies=UNLOCKED_CSRF)
async def import_accounts_preview(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    state = get_state(request)
    raw = await request.form()
    try:
        text, filename = await _upload_text(raw)
        preview = import_service.preview_accounts(db, text, import_service.fmt_from_name(filename, text))
    except AmmError as exc:
        return _page(request, db, error=str(exc), status=400)
    return _page(request, db, preview=preview, token=state.pending_imports.put("accounts", text))


def _reload_for_sign_in(db: Session, account_ids: list[int]) -> list:
    """Fresh account rows (after commit) that are enabled and have a stored credential to sign in with."""
    # expire_all: a pooled session may still hold a pre-import copy of a row, so the browser step must see
    # credential_ref as it was committed.
    db.expire_all()
    repo = AccountRepository(db)
    return [a for a in (repo.get(i) for i in account_ids) if a and a.enabled and a.credential_ref]


@router.post("/accounts/confirm", dependencies=UNLOCKED_CSRF)
async def import_accounts_confirm(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    text = state.pending_imports.pop(str(raw.get("token") or ""), "accounts")
    if text is None:
        return flash_redirect("/import", "This import preview has expired. Upload the file again.", "error")
    try:
        result = import_service.apply_accounts_import(
            db,
            text,
            import_service.fmt_from_name("", text),
            state.credentials,
            default_group=state.settings.default_group or None,
        )
        db.commit()
    except AmmError as exc:
        db.rollback()
        return flash_redirect("/import", str(exc), "error")
    parts = [
        f"Imported {result['imported']} account(s); skipped {result['skipped']} (incl. {result['invalid']} invalid)."
    ]
    if result["saved"]:
        parts.append(f"Stored {result['saved']} password(s) in the encrypted vault.")
    if result["failed"]:
        parts.append(f"{result['failed']} password(s) could not be stored.")
    level = "warning" if result["failed"] else "success"
    sign_in_ids = result["sign_in_ids"]
    if sign_in_ids:
        # Auto sign in every new enabled account whose password was just stored on this import.
        try:
            accounts = _reload_for_sign_in(db, sign_in_ids)
            if accounts:
                outcome = await session_service.auto_login_imported(
                    db, state.browser, state.credentials, accounts
                )
                parts.append(
                    f"Auto sign in: {outcome['signed_in']} signed in, {outcome['attention']} need attention — open Sessions to review."
                )
                if outcome.get("blocked"):
                    parts.append(
                        "All browser session slots are in use by other open contexts — close some on Sessions or "
                        "raise Maximum active contexts in Settings."
                    )
                if outcome["attention"]:
                    level = "warning"
        except Exception:  # passwords are already stored; never fail the import because sign-in could not start
            db.rollback()
            parts.append("Auto sign in could not start — open Sessions to sign in.")
            level = "warning"
    return flash_redirect("/accounts", " ".join(parts), level)
