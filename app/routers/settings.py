"""Settings, PIN lock, encrypted backups."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy.orm import Session

from ..config import DEFAULT_LOGIN_URL, Settings
from ..schemas import SettingsForm
from ..security import hash_pin, verify_pin
from ..services import activity_service, backup_service
from ..services.browser_state import delete_legacy_profiles, legacy_profiles_info
from ..services.errors import AmmError
from ..web import UNLOCKED, UNLOCKED_CSRF, flash_redirect, get_db, get_state, redirect_to, render

router = APIRouter(prefix="/settings")


def _settings_context(request: Request, db: Session, error: str = "") -> dict:
    state = get_state(request)
    legacy_exists, legacy_bytes = legacy_profiles_info(state.paths.data_dir)
    return {
        "settings": state.settings,
        "paths": {
            "data_dir": str(state.paths.data_dir),
            "states": str(state.paths.states),
            "profiles": str(state.paths.profiles),
            "backups": str(state.backup_dir),
            "db": str(state.paths.db),
            "vault": str(state.paths.data_dir / "credentials.vault"),
        },
        "legacy_profiles": {"exists": legacy_exists, "bytes": legacy_bytes},
        "backups": state.backups(),
        "pin_set": bool(state.security.pin_hash),
        "error": error,
    }


@router.post("/cleanup-profiles", dependencies=UNLOCKED_CSRF)
async def cleanup_legacy_profiles(request: Request, db: Session = Depends(get_db)) -> Response:
    """User-confirmed deletion of the old browser_profiles folder only (sign-in may be needed again)."""
    state = get_state(request)
    raw = await request.form()
    if str(raw.get("confirm") or "") != "delete-legacy-browser-profiles":
        return flash_redirect("/settings", "Legacy profile deletion was not confirmed.", "error")
    if any(True for _ctx in state.browser.active()):
        return flash_redirect(
            "/settings", "Close all running browser contexts before deleting the legacy browser profiles.", "warning"
        )
    try:
        removed = delete_legacy_profiles(state.paths.data_dir)
    except AmmError as exc:
        return flash_redirect("/settings", str(exc), "error")
    except OSError as exc:
        return flash_redirect(
            "/settings", f"Could not delete the legacy browser profiles: {type(exc).__name__}", "error"
        )
    if not removed:
        return flash_redirect("/settings", "No legacy browser_profiles folder was found.")
    activity_service.log(
        db,
        "profiles_cleanup",
        f"Deleted the legacy {state.paths.profiles.name}/ folder; sign-in may be required again where no saved state exists",
    )
    db.commit()
    return flash_redirect(
        "/settings",
        "Deleted the legacy browser_profiles folder. Accounts still use their encrypted saved browser state; "
        "where none was saved, sign in again.",
    )


@router.get("", response_class=HTMLResponse, dependencies=UNLOCKED)
async def settings_page(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    return render(request, "settings.html", _settings_context(request, db), db=db)


@router.post("", response_class=HTMLResponse, dependencies=UNLOCKED_CSRF)
async def settings_save(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    try:
        form = SettingsForm(
            app_name=str(raw.get("app_name") or "").strip() or "Atomic Mail Manager",
            theme=str(raw.get("theme") or "system"),
            browser_executable=str(raw.get("browser_executable") or "").strip(),
            browser_headless="browser_headless" in raw,
            login_url=str(raw.get("login_url") or DEFAULT_LOGIN_URL).strip(),
            max_active_contexts=int(raw.get("max_active_contexts") or 3),
            session_inactivity_timeout_min=int(raw.get("session_inactivity_timeout_min") or 30),
            lock_timeout_min=int(raw.get("lock_timeout_min") or 0),
            default_view=str(raw.get("default_view") or "grid"),
            default_group=str(raw.get("default_group") or "").strip(),
            backup_dir=str(raw.get("backup_dir") or "").strip(),
            log_level=str(raw.get("log_level") or "INFO"),
        )
        new_settings = Settings(**form.model_dump())
        if not new_settings.login_url.lower().startswith(("https://", "http://")):
            raise ValueError("Login URL must start with https:// or http://")
    except (PydanticValidationError, ValueError) as exc:
        if isinstance(exc, PydanticValidationError):
            message = "Check the highlighted values: " + "; ".join(
                f"{'.'.join(str(p) for p in e.get('loc', []))}: {e.get('msg', '')}" for e in exc.errors()
            )
        else:
            message = str(exc)
        return render(request, "settings.html", _settings_context(request, db, message), db=db, status_code=400)
    state.save_settings(new_settings)
    activity_service.log(db, "settings_updated", "Settings saved")
    db.commit()
    return flash_redirect("/settings", "Settings saved.")


@router.post("/pin", response_class=HTMLResponse, dependencies=UNLOCKED_CSRF)
async def pin_save(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    current_pin = str(raw.get("current_pin") or "").strip()
    new_pin = str(raw.get("new_pin") or "").strip()
    confirm_pin = str(raw.get("confirm_pin") or "").strip()
    error = ""
    if state.security.pin_hash and not verify_pin(current_pin, state.security.pin_hash):
        error = "Current PIN is incorrect."
    elif new_pin:
        if not (4 <= len(new_pin) <= 12) or not new_pin.isdigit():
            error = "The PIN must be 4 to 12 digits."
        elif new_pin != confirm_pin:
            error = "The new PIN and its confirmation do not match."
    if error:
        return render(request, "settings.html", _settings_context(request, db, error), db=db, status_code=400)
    if new_pin:
        state.security.pin_hash = hash_pin(new_pin)
        message = "PIN saved. The dashboard will lock on startup and after the configured idle timeout."
    else:
        state.security.pin_hash = None
        state.lock.unlock()
        message = "PIN removed. The dashboard lock is disabled."
    state.save_security()
    activity_service.log(db, "pin_changed", "Dashboard PIN updated")
    db.commit()
    return flash_redirect("/settings", message)


@router.post("/lock", dependencies=UNLOCKED_CSRF)
async def lock_now(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    state = get_state(request)
    state.lock.lock()
    activity_service.log(db, "dashboard_locked", "Dashboard locked manually")
    db.commit()
    return redirect_to("/lock")


@router.post("/backup", dependencies=UNLOCKED_CSRF)
async def backup_create(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    try:
        path = backup_service.create_backup(db, state.credentials, state.master_key, state.backup_dir)
        db.commit()
    except Exception as exc:
        db.rollback()
        return flash_redirect("/settings", f"Backup failed: {type(exc).__name__}", "error")
    return flash_redirect("/settings", f"Created encrypted backup {path.name}.")


@router.post("/restore", dependencies=UNLOCKED_CSRF)
async def backup_restore(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    upload = raw.get("file")
    content = ""
    if upload is not None and hasattr(upload, "read"):
        data = await upload.read()
        if len(data) > 20_000_000:
            return flash_redirect("/settings", "Backup file is too large.", "error")
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            return flash_redirect("/settings", "Backup file is not UTF-8 text.", "error")
    if not content.strip():
        return flash_redirect("/settings", "Choose an encrypted backup file (.ammbak) to restore.", "error")
    try:
        result = backup_service.restore_backup(db, state.credentials, state.master_key, content)
        db.commit()
    except AmmError as exc:
        db.rollback()
        return flash_redirect("/settings", str(exc), "error")
    return flash_redirect(
        "/settings",
        f"Restored {result['added']} account(s) and {result['credentials_added']} credential(s); "
        f"skipped {result['skipped']} existing.",
    )


@router.post("/backups/delete", dependencies=UNLOCKED_CSRF)
async def backup_delete(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    name = str(raw.get("name") or "")
    safe = Path(name).name
    if not name or safe != name or not safe.endswith(backup_service.BACKUP_SUFFIX):
        return flash_redirect("/settings", "Invalid backup file name.", "error")
    path = state.backup_dir / safe
    if path.exists():
        path.unlink()
        return flash_redirect("/settings", f"Deleted backup {safe}.")
    return flash_redirect("/settings", "Backup file not found.", "warning")
