"""Account Add/Edit web form: stored password, error re-render, CSRF, bulk route and open-and-login."""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qs, unquote_plus, urlparse

import pytest
from conftest import (
    ATOMIC_PASSWORD,
    ATOMIC_USERNAME,
    TEST_PASSWORD,
    add_account,
    csrf_post,
    get_account_row,
    make_settings,
    save_password,
)
from sqlalchemy import select

from app.models import Account, ActivityLog

NEW_PASSWORD = "N3w-Pa55word!"
MAILBOX_URL = "https://atomicmail.io/app/mailbox/6b2d70e5230843441fccfe13"


@pytest.fixture
def web(make_client, fake_pw, memory_keyring):
    with make_client(settings=make_settings(), browser_factory=fake_pw, keyring_backend=memory_keyring) as client:
        browser = client.app.state.amm.browser
        browser.step_timeout_ms = 60
        browser.settle_timeout_s = 0.05
        browser.inbox_timeout_s = 0.05
        browser.submit_pause_ms = 1
        yield client


def state_of(client):
    return client.app.state.amm


def flash(resp) -> tuple[str, str]:
    query = parse_qs(urlparse(resp.headers["location"]).query)
    return query.get("msg", [""])[0], query.get("level", [""])[0]


def account_by_email(state, email: str) -> Account:
    with state.sessions() as db:
        row = db.scalar(select(Account).where(Account.email == email))
        assert row is not None
        db.expunge(row)
        return row


def assert_password_not_persisted_in_text(state, password: str = TEST_PASSWORD) -> None:
    with state.sessions() as db:
        for log in db.scalars(select(ActivityLog)).all():
            assert password not in (log.message or "")
        for acct in db.scalars(select(Account)).all():
            for col in (acct.status_detail, acct.notes, acct.description, acct.display_name):
                assert password not in (col or "")


def test_create_with_password_saves_credential_and_never_leaks_it(web, fake_pw):
    state = state_of(web)
    # The route now auto-signs-in right after saving; force the sign-in start to fail to see the "Password saved" flash.
    fake_pw.launch_error = RuntimeError("no browser")
    resp = csrf_post(
        web,
        "/accounts",
        data={"email": "vault@atomicmail.io", "password": TEST_PASSWORD, "enabled": "on"},
    )
    assert resp.status_code == 303
    location = resp.headers["location"]
    assert location.split("?")[0] == "/accounts"
    assert "Password saved" in unquote_plus(location)
    assert TEST_PASSWORD not in location and TEST_PASSWORD not in unquote_plus(location)
    assert TEST_PASSWORD not in resp.text

    acct = account_by_email(state, "vault@atomicmail.io")
    assert acct.enabled is True
    assert acct.credential_ref
    assert state.credentials.has_password(acct.credential_ref) is True
    assert state.credentials.get_password(acct.credential_ref) == TEST_PASSWORD
    assert_password_not_persisted_in_text(state)

    follow = web.get(location)
    assert follow.status_code == 200
    assert TEST_PASSWORD not in follow.text


def test_create_with_password_signs_in_automatically(web, fake_pw):
    state = state_of(web)

    def atomic_hook(page):
        page.atomic = True
        page.inbox_url = MAILBOX_URL

    fake_pw.default_page_hook = atomic_hook
    state.browser.submit_pause_ms = 1
    resp = csrf_post(
        web,
        "/accounts",
        data={"email": "autosignin@atomicmail.io", "password": TEST_PASSWORD, "enabled": "on"},
    )
    assert resp.status_code == 303
    msg, level = flash(resp)
    assert level == "success"
    assert "Signed in with the stored credential" in msg
    assert TEST_PASSWORD not in msg and TEST_PASSWORD not in resp.headers["location"]
    acct = account_by_email(state, "autosignin@atomicmail.io")
    assert acct.status == "logged_in" and acct.last_login_at is not None
    page = fake_pw.last_context.page
    assert (ATOMIC_USERNAME, "autosignin@atomicmail.io") in page.filled
    assert (ATOMIC_PASSWORD, TEST_PASSWORD) in page.filled
    assert_password_not_persisted_in_text(state)


@pytest.mark.parametrize("extra", [{}, {"password": ""}])
def test_create_without_password_is_rejected(web, fake_pw, extra):
    state = state_of(web)
    resp = csrf_post(web, "/accounts", data={"email": "nopass@atomicmail.io", "enabled": "on", **extra})
    assert resp.status_code == 400
    assert 'action="/accounts"' in resp.text
    assert "Password is required for a new account." in resp.text
    assert "nopass@atomicmail.io" in resp.text  # the form keeps the email, never the password
    assert TEST_PASSWORD not in resp.text
    with state.sessions() as db:
        assert db.scalars(select(Account)).all() == []
    assert fake_pw.launched == []


def test_edit_without_stored_credential_requires_a_password(web, fake_pw):
    state = state_of(web)
    acc = add_account(state, "editnocred@atomicmail.io")
    resp = csrf_post(
        web,
        f"/accounts/{acc.id}",
        data={"email": "editnocred@atomicmail.io", "password": "", **EDIT_FIELDS},
    )
    assert resp.status_code == 400
    assert f'action="/accounts/{acc.id}"' in resp.text
    assert "Password is required when no password is stored for this account." in resp.text
    row = get_account_row(state, acc.id)
    assert row.display_name != "Edited"
    assert not row.credential_ref
    assert fake_pw.launched == []


def test_account_form_marks_password_required_only_without_a_stored_credential(web):
    state = state_of(web)
    no_cred = add_account(state, "formnocred@atomicmail.io")
    with_cred = add_account(state, "formhascred@atomicmail.io")
    save_password(state, with_cred, TEST_PASSWORD)

    def password_input(page: str) -> str:
        match = re.search(r'<input[^>]*id="password"[^>]*>', page)
        assert match is not None
        return match.group(0)

    add = web.get("/accounts/new")
    assert add.status_code == 200
    assert "required" in password_input(add.text)
    assert "(optional — needed for Auto sign in)" not in add.text

    edit_no_cred = web.get(f"/accounts/{no_cred.id}/edit")
    assert "required" in password_input(edit_no_cred.text)

    edit_with_cred = web.get(f"/accounts/{with_cred.id}/edit")
    assert "required" not in password_input(edit_with_cred.text)
    assert "Leave blank to keep the stored password" in edit_with_cred.text


EDIT_FIELDS = {
    "display_name": "Edited",
    "description": "d",
    "notes": "n",
    "group_id": "",
    "new_group": "",
    "enabled": "on",
}


def test_edit_with_password_replaces_credential_and_blank_keeps_it(web, fake_pw):
    state = state_of(web)
    fake_pw.launch_error = RuntimeError("no browser")  # keep the post-save auto sign-in from running
    acc = add_account(state, "edit@atomicmail.io")
    ref = save_password(state, acc, TEST_PASSWORD)

    resp = csrf_post(
        web,
        f"/accounts/{acc.id}",
        data={"email": "edit@atomicmail.io", "password": NEW_PASSWORD, **EDIT_FIELDS},
    )
    assert resp.status_code == 303
    msg, _ = flash(resp)
    assert "Password saved" in msg
    row = get_account_row(state, acc.id)
    assert row.credential_ref == ref
    assert state.credentials.get_password(ref) == NEW_PASSWORD
    assert row.display_name == "Edited"

    resp = csrf_post(
        web,
        f"/accounts/{acc.id}",
        data={"email": "edit@atomicmail.io", "password": "", **EDIT_FIELDS},
    )
    assert resp.status_code == 303
    msg, _ = flash(resp)
    assert "Password saved" not in msg
    row = get_account_row(state, acc.id)
    assert row.credential_ref == ref
    assert state.credentials.get_password(ref) == NEW_PASSWORD


def test_create_error_rerender_does_not_echo_password_or_create_account(web, memory_keyring):
    state = state_of(web)
    resp = csrf_post(
        web,
        "/accounts",
        data={"email": "not-an-email", "password": TEST_PASSWORD, "enabled": "on"},
    )
    assert resp.status_code == 400
    assert 'action="/accounts"' in resp.text
    assert "Add account" in resp.text
    assert TEST_PASSWORD not in resp.text
    assert html.escape(TEST_PASSWORD) not in resp.text
    with state.sessions() as db:
        assert db.scalars(select(Account)).all() == []
    assert not any(call[0] == "set" for call in memory_keyring.calls)


def test_edit_form_placeholders_reflect_stored_credential(web):
    state = state_of(web)
    with_cred = add_account(state, "hascred@atomicmail.io")
    save_password(state, with_cred, TEST_PASSWORD)
    no_cred = add_account(state, "nocred@atomicmail.io")

    resp = web.get(f"/accounts/{with_cred.id}/edit")
    assert resp.status_code == 200
    assert "Leave blank to keep the stored password" in resp.text
    assert 'placeholder="Enter password"' not in resp.text
    assert TEST_PASSWORD not in resp.text

    resp = web.get(f"/accounts/{no_cred.id}/edit")
    assert resp.status_code == 200
    assert 'placeholder="Enter password"' in resp.text
    assert "Leave blank to keep the stored password" not in resp.text


def test_account_forms_require_csrf(web):
    state = state_of(web)
    acc = add_account(state, "csrf@atomicmail.io")
    assert web.post("/accounts", data={"email": "other@atomicmail.io"}, follow_redirects=False).status_code == 403
    assert web.post(f"/accounts/{acc.id}", data={"email": "csrf@atomicmail.io"}, follow_redirects=False).status_code == 403
    with state.sessions() as db:
        assert [a.email for a in db.scalars(select(Account)).all()] == ["csrf@atomicmail.io"]


def test_bulk_route_is_not_shadowed_and_works(web):
    state = state_of(web)
    acc = add_account(state, "bulk@atomicmail.io")
    acc2 = add_account(state, "bulk2@atomicmail.io")
    # httpx 0.29 no longer accepts a list of tuples for data=; a dict with a list value sends repeated ids.
    resp = csrf_post(web, "/accounts/bulk", data={"ids": [str(acc.id), str(acc2.id)], "action": "favorite"})
    assert resp.status_code == 303
    msg, _ = flash(resp)
    assert "favorites" in msg and "2 account(s)" in msg
    assert get_account_row(state, acc.id).favorite is True
    assert get_account_row(state, acc2.id).favorite is True

    resp = csrf_post(web, "/accounts/bulk", data={"action": "enable"})
    assert resp.status_code == 303
    msg, _ = flash(resp)
    assert "Select at least one account" in msg


def test_open_and_login_without_stored_credential_flashes_error(web, fake_pw):
    state = state_of(web)
    acc = add_account(state, "webopen@atomicmail.io")

    resp = csrf_post(web, f"/sessions/{acc.id}/open-and-login")
    assert resp.status_code == 303
    msg, level = flash(resp)
    assert level == "error"
    assert "No stored credential" in msg
    assert len(fake_pw.launched) == 1


def test_bulk_auto_login_signs_in_selected_accounts_that_have_passwords(web, fake_pw):
    state = state_of(web)

    def atomic_hook(page):
        page.atomic = True
        page.inbox_url = MAILBOX_URL

    fake_pw.default_page_hook = atomic_hook
    state.browser.submit_pause_ms = 1
    with_pw = add_account(state, "bulklogin1@atomicmail.io")
    save_password(state, with_pw, "Bulk-Pass-1")
    second = add_account(state, "bulklogin2@atomicmail.io")
    save_password(state, second, "Bulk-Pass-2")
    no_pw = add_account(state, "bulklogin3@atomicmail.io")

    resp = csrf_post(
        web,
        "/accounts/bulk",
        data={"ids": [str(with_pw.id), str(second.id), str(no_pw.id)], "action": "auto_login"},
    )
    assert resp.status_code == 303
    msg, level = flash(resp)
    assert level == "warning"  # one selected account was skipped
    assert "Bulk Auto sign in: 2 signed in, 0 need attention, 1 skipped" in msg
    assert "Bulk-Pass" not in msg and "password" not in msg.lower().split("skipped")[0]
    assert get_account_row(state, with_pw.id).status == "logged_in"
    assert get_account_row(state, second.id).status == "logged_in"
    assert get_account_row(state, no_pw.id).status == "saved"
    assert len(fake_pw.launched) == 1  # one shared browser for both contexts
    assert len(fake_pw.contexts) == 2


def test_bulk_auto_login_without_any_stored_password_warns_and_starts_nothing(web, fake_pw):
    state = state_of(web)
    acc = add_account(state, "bulknopw@atomicmail.io")
    resp = csrf_post(web, "/accounts/bulk", data={"ids": [str(acc.id)], "action": "auto_login"})
    assert resp.status_code == 303
    msg, level = flash(resp)
    assert level == "warning" and "None of the selected accounts has a stored password" in msg
    assert fake_pw.launched == []


def test_open_and_login_with_stored_credential_signs_in(web, fake_pw):
    state = state_of(web)

    def atomic_hook(page):
        page.atomic = True
        page.inbox_url = MAILBOX_URL

    fake_pw.default_page_hook = atomic_hook
    state.browser.submit_pause_ms = 1
    acc = add_account(state, "websignin@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)

    resp = csrf_post(web, f"/sessions/{acc.id}/open-and-login")
    assert resp.status_code == 303
    msg, level = flash(resp)
    assert level == "success"
    assert "Signed in with the stored credential" in msg
    assert TEST_PASSWORD not in msg and TEST_PASSWORD not in resp.headers["location"]
    assert len(fake_pw.launched) == 1
    row = get_account_row(state, acc.id)
    assert row.status == "logged_in"
    assert row.last_login_at is not None
    page = fake_pw.last_context.page
    assert (ATOMIC_USERNAME, "websignin@atomicmail.io") in page.filled
    assert (ATOMIC_PASSWORD, TEST_PASSWORD) in page.filled
    assert_password_not_persisted_in_text(state)


def test_pages_load_static_assets_with_a_cache_busting_version(web):
    page = web.get("/accounts")
    assert page.status_code == 200
    assert "/static/css/app.css?v=" in page.text
    assert "/static/js/app.js?v=" in page.text
    lock = web.get("/lock")
    if lock.status_code == 200:
        assert "/static/css/app.css?v=" in lock.text
        assert "/static/js/app.js?v=" in lock.text


def test_accounts_live_filters_render_full_page_and_fragment(web):
    state = state_of(web)
    add_account(state, "livealpha@atomicmail.io")
    add_account(state, "livebeta@atomicmail.io", favorite=True)
    add_account(state, "livegamma@atomicmail.io")

    page = web.get("/accounts")
    assert page.status_code == 200
    assert 'id="accounts-filters"' in page.text
    assert 'id="accounts-results"' in page.text
    # No Apply button: the filter bar applies on its own.
    assert "> Apply</button>" not in page.text.split('id="bulk-form"')[0]
    assert "livealpha@atomicmail.io" in page.text

    frag = web.get(
        "/accounts?q=livebeta&sort=email_desc",
        headers={"X-Requested-With": "accounts-results"},
    )
    assert frag.status_code == 200
    # Fragment only: no page chrome, no filter form, just the results region.
    assert "<html" not in frag.text and 'id="accounts-filters"' not in frag.text
    assert frag.text.lstrip().startswith('<div id="accounts-results"')
    assert "livebeta@atomicmail.io" in frag.text
    assert "livealpha@atomicmail.io" not in frag.text
    assert 'data-count-text="1 account matching' in frag.text
    assert 'data-title="All Accounts"' in frag.text

    # Sorting applies to the fragment too.
    frag_sorted = web.get("/accounts?sort=email_asc", headers={"X-Requested-With": "accounts-results"})
    assert frag_sorted.text.index("livealpha@atomicmail.io") < frag_sorted.text.index("livebeta@atomicmail.io")

    # Empty state still answers the fragment request (the "Clear filters" link uses data-clear).
    empty = web.get("/accounts?q=zzz-nobody", headers={"X-Requested-With": "accounts-results"})
    assert empty.status_code == 200
    assert "No accounts match your filters" in empty.text
    assert 'data-count-text="0 accounts matching' in empty.text
    assert "data-clear" in empty.text
