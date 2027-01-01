"""Account list, CRUD, credential management and bulk operations."""

from __future__ import annotations

import math
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy.orm import Session

from ..models import AccountStatus
from ..repositories import AccountFilter, AccountRepository, GroupRepository
from ..schemas import AccountForm, BulkForm, CredentialForm
from ..services import account_service, export_service, session_service
from ..services.errors import AmmError, NotFoundError, ValidationError
from ..web import UNLOCKED, UNLOCKED_CSRF, flash_redirect, get_db, get_state, redirect_to, render, safe_next
from .sessions import auto_login_flash

router = APIRouter(prefix="/accounts")

STATUS_LABELS: dict[str, str] = {
    "saved": "Saved",
    "not_logged_in": "Not logged in",
    "logged_in": "Logged in",
    "session_expired": "Session expired",
    "auth_required": "Authentication required",
    "error": "Error",
}
STATUS_OPTIONS = [
    ("", "All statuses"),
    ("logged_in", "Logged in"),
    ("not_logged_in", "Not logged in"),
    ("saved", "Saved"),
    ("session_expired", "Session expired"),
    ("auth_required", "Authentication required"),
    ("error", "Error"),
    ("login_required", "Login required (any)"),
    ("favorite", "Favorites"),
    ("disabled", "Disabled"),
]
SORT_OPTIONS = [
    ("recent", "Recent activity"),
    ("email_asc", "Email A–Z"),
    ("email_desc", "Email Z–A"),
    ("name_asc", "Name A–Z"),
    ("created_desc", "Newest first"),
    ("created_asc", "Oldest first"),
    ("last_login", "Last login"),
]
FILTER_TITLES = {
    "logged_in": "Logged-in Accounts",
    "not_logged_in": "Not Logged In",
    "saved": "Saved Accounts",
    "session_expired": "Expired Sessions",
    "auth_required": "Authentication Required",
    "error": "Accounts With Errors",
    "login_required": "Login Required",
    "favorite": "Favorites",
    "disabled": "Disabled Accounts",
}


def _back(raw, fallback: str) -> str:
    return safe_next(str(raw.get("next") or ""), fallback)


def _form_from_raw(raw) -> AccountForm:
    return AccountForm(
        email=str(raw.get("email") or ""),
        display_name=str(raw.get("display_name") or ""),
        description=str(raw.get("description") or ""),
        notes=str(raw.get("notes") or ""),
        group_id=str(raw.get("group_id") or ""),
        new_group=str(raw.get("new_group") or ""),
        favorite="favorite" in raw,
        enabled="enabled" in raw,
        password=str(raw.get("password") or ""),
    )


def _form_error(raw) -> dict:
    # Never include the password: an error re-render must not echo it back.
    return {
        "email": raw.get("email", ""),
        "display_name": raw.get("display_name", ""),
        "description": raw.get("description", ""),
        "notes": raw.get("notes", ""),
        "group_id": raw.get("group_id", ""),
        "new_group": raw.get("new_group", ""),
        "favorite": "favorite" in raw,
        "enabled": "enabled" in raw,
    }


def _error_text(exc: Exception) -> str:
    if isinstance(exc, PydanticValidationError):
        return "; ".join(str(e.get("msg", "")) for e in exc.errors())
    return str(exc)


@router.get("", response_class=HTMLResponse, dependencies=UNLOCKED)
async def accounts_list(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    state = get_state(request)
    qp = request.query_params
    q = (qp.get("q") or "").strip()
    status = qp.get("status") or ""
    if status not in STATUS_LABELS and status not in ("", "disabled", "favorite", "login_required"):
        status = ""
    raw_group = qp.get("group_id") or ""
    group_id = int(raw_group) if raw_group.isdigit() else None
    sort = qp.get("sort") or "recent"
    if sort not in dict(SORT_OPTIONS):
        sort = "recent"
    view = qp.get("view") or state.settings.default_view
    if view not in ("grid", "table"):
        view = "grid"
    try:
        page = max(1, int(qp.get("page") or "1"))
    except ValueError:
        page = 1
    per_page = 50  # at least 50 accounts per page in both grid and table views
    repo = AccountRepository(db)
    items, total = repo.list(
        AccountFilter(q=q, status=status, group_id=group_id, sort=sort, page=page, per_page=per_page)
    )
    pages = max(1, math.ceil(total / per_page))
    if page > pages and total > 0:
        page = pages
        items, total = repo.list(
            AccountFilter(q=q, status=status, group_id=group_id, sort=sort, page=page, per_page=per_page)
        )

    groups = GroupRepository(db).list_with_counts()
    group_name = ""
    if group_id is not None:
        g = GroupRepository(db).get(group_id)
        group_name = g.name if g else ""
    if group_name:
        filter_title = f"Group: {group_name}"
    elif status:
        filter_title = FILTER_TITLES.get(status, "Accounts")
    else:
        filter_title = "All Accounts"

    params: list[tuple[str, str]] = [("q", q), ("status", status), ("sort", sort)]
    if group_id is not None:
        params.append(("group_id", str(group_id)))

    count_text = f"{total} account{'' if total == 1 else 's'}" + (f" matching \u201c{q}\u201d" if q else "")
    # Live filters fetch only the results region; a normal navigation renders the full page.
    template = (
        "partials/accounts_results.html"
        if request.headers.get("x-requested-with") == "accounts-results"
        else "accounts.html"
    )
    return render(
        request,
        template,
        {
            "count_text": count_text,
            "page_title": f"{state.settings.app_name} \u00b7 {filter_title}",
            "accounts": items,
            "total": total,
            "page": page,
            "pages": pages,
            "per_page": per_page,
            "q": q,
            "status": status,
            "group_id": group_id,
            "sort": sort,
            "view": view,
            "groups": groups,
            "counts": repo.counts(),
            "filter_title": filter_title,
            "open_ids": [c.account_id for c in state.browser.active()],
            "sort_options": SORT_OPTIONS,
            "status_options": STATUS_OPTIONS,
            "base_qs": urlencode(params),
        },
        db=db,
    )


@router.get("/new", response_class=HTMLResponse, dependencies=UNLOCKED)
async def account_new(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    return render(
        request,
        "account_form.html",
        {"account": None, "groups": GroupRepository(db).list_with_counts(), "error": "", "form": {}, "is_edit": False},
        db=db,
    )


@router.get("/export", dependencies=UNLOCKED)
async def accounts_export(request: Request) -> Response:
    """Legacy direct-download link: send it to the preview page where the export is confirmed."""
    params: dict[str, str] = {"fmt": export_service.parse_format(request.query_params.get("fmt"))}
    ids = export_service.parse_ids(request.query_params.get("ids"))
    if ids:
        params["ids"] = ",".join(str(i) for i in ids)
    return redirect_to(f"/export?{urlencode(params)}")


@router.post("", response_class=HTMLResponse, dependencies=UNLOCKED_CSRF)
async def account_create(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    try:
        form = _form_from_raw(raw)
        if not form.password:
            raise ValidationError("Password is required for a new account.")
        account = account_service.create_account(db, form, default_group=state.settings.default_group or None)
        account_service.save_credential(db, account, form.password, state.credentials)
        db.commit()
    except (AmmError, PydanticValidationError, RuntimeError) as exc:
        db.rollback()
        return render(
            request,
            "account_form.html",
            {
                "account": None,
                "groups": GroupRepository(db).list_with_counts(),
                "error": _error_text(exc),
                "form": _form_error(raw),
                "is_edit": False,
            },
            db=db,
            status_code=400,
        )
    back = safe_next(str(raw.get("next") or ""), "/accounts")
    return await _after_password_saved(request, db, account, back, added=True)


async def _after_password_saved(request: Request, db: Session, account, back: str, added: bool) -> Response:
    """An account saved with a password signs in right away (the browser profile starts lazily)."""
    state = get_state(request)
    try:
        result = await session_service.open_and_login(
            db, account, state.browser, state.credentials, relogin=account.status == AccountStatus.LOGGED_IN.value
        )
        db.commit()
    except AmmError as exc:
        db.rollback()
        return flash_redirect(back, f"Password saved, but Auto sign in could not start: {exc}", "warning")
    msg, level = auto_login_flash(result)
    verb = "Added" if added else "Saved"
    return flash_redirect(back, f"{verb} {account.email}. {msg}", level)


@router.get("/{account_id}", response_class=HTMLResponse, dependencies=UNLOCKED)
async def account_detail(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    try:
        account = account_service.get_account(db, account_id)
    except NotFoundError as exc:
        return flash_redirect("/accounts", str(exc), "error")
    from ..services import activity_service

    logs, _ = activity_service.list_activity(db, limit=25, account_id=account.id)
    return render(
        request,
        "account_detail.html",
        {
            "account": account,
            "logs": logs,
            "has_credential": bool(account.credential_ref) and state.credentials.has_password(account.credential_ref),
            "is_open": state.browser.get(account.id) is not None,
        },
        db=db,
    )


@router.get("/{account_id}/edit", response_class=HTMLResponse, dependencies=UNLOCKED)
async def account_edit(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    try:
        account = account_service.get_account(db, account_id)
    except NotFoundError as exc:
        return flash_redirect("/accounts", str(exc), "error")
    return render(
        request,
        "account_form.html",
        {
            "account": account,
            "groups": GroupRepository(db).list_with_counts(),
            "error": "",
            "form": {},
            "is_edit": True,
        },
        db=db,
    )


@router.post("/bulk", dependencies=UNLOCKED_CSRF)
async def accounts_bulk(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    ids = [int(v) for v in raw.getlist("ids") if str(v).isdigit()]
    try:
        form = BulkForm(ids=ids, action=str(raw.get("action") or "enable"), group_id=str(raw.get("group_id") or ""))
    except PydanticValidationError:
        return flash_redirect("/accounts", "Unknown bulk action.", "error")
    repo = AccountRepository(db)
    accounts = [a for a in (repo.get(i) for i in form.ids) if a is not None]
    if not accounts:
        return flash_redirect("/accounts", "Select at least one account first.", "warning")

    action = form.action
    if action in ("export_csv", "export_json", "export_txt"):
        fmt = action.removeprefix("export_")
        return redirect_to(f"/export?{urlencode({'fmt': fmt, 'ids': ','.join(str(a.id) for a in accounts)})}")

    message = f"Updated {len(accounts)} account(s)."
    if action == "enable":
        account_service.bulk_set_enabled(db, accounts, True)
        message = f"Enabled {len(accounts)} account(s)."
    elif action == "disable":
        account_service.bulk_set_enabled(db, accounts, False)
        db.commit()  # release SQLite's single writer before awaiting the browser
        for a in accounts:
            try:
                await state.browser.close(a.id)
            except Exception:
                pass
        message = f"Disabled {len(accounts)} account(s)."
    elif action == "favorite":
        account_service.bulk_set_favorite(accounts, True)
        message = f"Added {len(accounts)} account(s) to favorites."
    elif action == "unfavorite":
        account_service.bulk_set_favorite(accounts, False)
        message = f"Removed {len(accounts)} account(s) from favorites."
    elif action == "group":
        group = GroupRepository(db).get(int(form.group_id)) if form.group_id.isdigit() else None
        if group is None:
            return flash_redirect("/accounts", "Choose a group to move the selected accounts into.", "error")
        account_service.set_group(db, accounts, group)
        message = f"Moved {len(accounts)} account(s) to {group.name}."
    elif action == "ungroup":
        account_service.set_group(db, accounts, None)
        message = f"Removed {len(accounts)} account(s) from their groups."
    elif action == "delete":
        for a in accounts:
            try:
                await state.browser.close(a.id)
            except Exception:
                pass
            account_service.delete_account(db, a, state.credentials, state.paths.states)
            db.commit()  # release SQLite's single writer before the next await
        message = f"Deleted {len(accounts)} account(s)."
    elif action == "auto_login":
        enabled = [a for a in accounts if a.enabled and a.credential_ref]
        skipped = len(accounts) - len(enabled)
        db.commit()
        if not enabled:
            return flash_redirect(
                "/accounts",
                "None of the selected accounts has a stored password or is enabled. Save passwords first.",
                "warning",
            )
        # Clear any stale pooled/cached rows so every browser step reads the committed credential_ref.
        db.expire_all()
        outcome = await session_service.auto_login_imported(
            db, state.browser, state.credentials, [repo.get(a.id) for a in enabled]
        )
        message = f"Bulk Auto sign in: {outcome['signed_in']} signed in, {outcome['attention']} need attention"
        if skipped:
            message += f", {skipped} skipped (no stored password or disabled)"
        if outcome.get("blocked"):
            active = len(state.browser.active())
            message += (
                f". The browser session limit ({state.settings.max_active_contexts}) is in use by other open "
                f"contexts ({active} running) — close some on Sessions or raise Maximum active contexts in Settings"
            )
        message += ". Open Sessions to review."
        return flash_redirect("/accounts", message, "warning" if outcome["attention"] or skipped else "success")
    db.commit()
    return flash_redirect("/accounts", message)


@router.post("/{account_id}", response_class=HTMLResponse, dependencies=UNLOCKED_CSRF)
async def account_update(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    try:
        account = account_service.get_account(db, account_id)
    except NotFoundError as exc:
        return flash_redirect("/accounts", str(exc), "error")
    try:
        form = _form_from_raw(raw)
        if not account.credential_ref and not form.password:
            raise ValidationError("Password is required when no password is stored for this account.")
        account_service.update_account(db, account, form, default_group=state.settings.default_group or None)
        if form.password:
            account_service.save_credential(db, account, form.password, state.credentials)
        db.commit()
    except (AmmError, PydanticValidationError, RuntimeError) as exc:
        db.rollback()
        return render(
            request,
            "account_form.html",
            {
                "account": account,
                "groups": GroupRepository(db).list_with_counts(),
                "error": _error_text(exc),
                "form": _form_error(raw),
                "is_edit": True,
            },
            db=db,
            status_code=400,
        )
    back = _back(raw, f"/accounts/{account.id}")
    if form.password:
        return await _after_password_saved(request, db, account, back, added=False)
    message = f"Saved {account.email}."
    return flash_redirect(back, message)


@router.post("/{account_id}/delete", dependencies=UNLOCKED_CSRF)
async def account_delete(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    try:
        account = account_service.get_account(db, account_id)
    except NotFoundError as exc:
        return flash_redirect("/accounts", str(exc), "error")
    email = account.email
    try:
        await state.browser.close(account.id)
    except Exception:
        pass
    account_service.delete_account(db, account, state.credentials, state.paths.states)
    db.commit()
    return flash_redirect(_back(raw, "/accounts"), f"Deleted {email}.")


@router.post("/{account_id}/toggle", dependencies=UNLOCKED_CSRF)
async def account_toggle(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    field = str(raw.get("field") or "enabled")
    if field not in ("enabled", "favorite"):
        return flash_redirect(_back(raw, "/accounts"), "Unknown toggle.", "error")
    try:
        account = account_service.get_account(db, account_id)
    except NotFoundError as exc:
        return flash_redirect("/accounts", str(exc), "error")
    if field == "enabled":
        new_value = not account.enabled
        account_service.bulk_set_enabled(db, [account], new_value)
        db.commit()  # release SQLite's single writer before awaiting the browser
        message = f"{'Enabled' if new_value else 'Disabled'} {account.email}."
        if not new_value:
            try:
                await state.browser.close(account.id)
            except Exception:
                pass
    else:
        new_value = not account.favorite
        account_service.bulk_set_favorite([account], new_value)
        message = f"{'Added to' if new_value else 'Removed from'} favorites: {account.email}."
    db.commit()
    return flash_redirect(_back(raw, "/accounts"), message)


@router.post("/{account_id}/credential", dependencies=UNLOCKED_CSRF)
async def credential_save(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    try:
        account = account_service.get_account(db, account_id)
        cred = CredentialForm(password=str(raw.get("password") or ""))
        account_service.save_credential(db, account, cred.password, state.credentials)
        db.commit()
    except (AmmError, RuntimeError) as exc:
        db.rollback()
        return flash_redirect(f"/accounts/{account_id}", f"Could not save credential: {type(exc).__name__}", "error")
    return flash_redirect(f"/accounts/{account_id}", "Password stored securely in the credential store.")


@router.post("/{account_id}/credential/delete", dependencies=UNLOCKED_CSRF)
async def credential_delete(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    try:
        account = account_service.get_account(db, account_id)
        account_service.delete_credential(db, account, state.credentials)
        db.commit()
    except NotFoundError as exc:
        return flash_redirect("/accounts", str(exc), "error")
    return flash_redirect(f"/accounts/{account_id}", "Stored credential removed.")

