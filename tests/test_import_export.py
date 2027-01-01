"""Import validation/preview/apply, PendingImports, export formatting and the import/export HTTP routes."""

from __future__ import annotations

import csv
import io
import json
import time
from urllib.parse import unquote_plus

import pytest
from conftest import (
    TEST_PASSWORD,
    account_form,
    add_account,
    csrf_get,
    csrf_post,
    make_settings,
    parse_hidden_token,
    save_password,
)
from sqlalchemy import func, select

from app.db import init_db, make_engine, make_session_factory
from app.models import Account, ActivityLog
from app.repositories import GroupRepository
from app.services import account_service, export_service, import_service
from app.services.errors import ValidationError
from app.services.export_service import EXPORT_FIELDS, parse_ids
from app.services.import_service import (
    MAX_IMPORT_BYTES,
    PendingImports,
    apply_accounts_import,
    parse_accounts,
    preview_accounts,
)


def account_count(db) -> int:
    return int(db.scalar(select(func.count(Account.id))) or 0)


def actions(rows: list[dict]) -> list[str]:
    return [r["action"] for r in rows]


# --------------------------------------------------------------------------- accounts parsing / preview


class TestAccountParsing:
    def test_csv_valid_invalid_duplicate_and_favorite_variants(self, db):
        content = (
            "email,display_name,group,description,notes,favorite\n"
            "good1@atomicmail.io,Good One,Work,desc,note,true\n"
            "GOOD2@AtomicMail.io,,Clients,,,1\n"
            "bad@gmail.com,Bad,,,,\n"
            "missing-domain@,Missing,,,,\n"
            ",No Email,,,,\n"
            "good1@atomicmail.io,Dup In File,Work,,,false\n"
            "good3@atomicmail.io,Good Three,,,,\n"
        )
        rows = parse_accounts(content, "csv")
        assert [(r.row, r.email, r.action) for r in rows] == [
            (2, "good1@atomicmail.io", "new"),
            (3, "good2@atomicmail.io", "new"),
            (4, "bad@gmail.com", "invalid"),
            (5, "missing-domain@", "invalid"),
            (6, "", "invalid"),
            (7, "good1@atomicmail.io", "duplicate"),
            (8, "good3@atomicmail.io", "new"),
        ]
        assert rows[0].display_name == "Good One" and rows[0].group == "Work" and rows[0].description == "desc"
        assert rows[0].notes == "note" and rows[0].favorite is True
        assert rows[1].favorite is True  # "1"
        assert rows[6].favorite is False

    def test_favorite_truthy_values(self):
        content = "email,favorite\n" + "\n".join(
            f"u{i}@atomicmail.io,{v}" for i, v in enumerate(["true", "TRUE", "1", "yes", "y", "on", "false", "0", "", "no"])
        )
        rows = parse_accounts(content, "csv")
        assert [r.favorite for r in rows] == [True, True, True, True, True, True, False, False, False, False]

    def test_utf8_bom_and_whitespace_headers(self):
        content = "\ufeff Email , Display_Name \n bom@atomicmail.io , BOM Name \n"
        rows = parse_accounts(content, "csv")
        assert rows[0].email == "bom@atomicmail.io" and rows[0].display_name == "BOM Name" and rows[0].action == "new"

    def test_json_list_form_and_object_form(self):
        as_list = json.dumps(
            [{"email": "j1@atomicmail.io", "display_name": "J1", "favorite": True, "group": "G"}, {"email": "bad"}]
        )
        rows = parse_accounts(as_list, "json")
        assert rows[0].email == "j1@atomicmail.io" and rows[0].favorite is True and rows[0].action == "new"
        assert rows[1].action == "invalid"

        as_object = json.dumps({"accounts": [{"email": "j2@atomicmail.io", "name": "Alias Name"}], "other": 1})
        rows = parse_accounts(as_object, "json")
        assert len(rows) == 1 and rows[0].email == "j2@atomicmail.io" and rows[0].display_name == "Alias Name"

        quoted = json.dumps([{"email": "j3@atomicmail.io", "display_name": 123, "favorite": "1", "notes": None}])
        rows = parse_accounts(quoted, "json")
        assert rows[0].display_name == "123" and rows[0].favorite is True and rows[0].notes == ""

    def test_json_wrong_shape_rejected(self):
        with pytest.raises(ValidationError, match="JSON must be a list"):
            parse_accounts('{"accounts": "nope"}', "json")
        with pytest.raises(ValidationError, match="JSON must be a list"):
            parse_accounts('"just a string"', "json")
        with pytest.raises(ValidationError, match="not an object"):
            parse_accounts('[{"email": "a@atomicmail.io"}, 42]', "json")
        # Plain strings are an "email [password …]" line: a non-address becomes an invalid row.
        rows = parse_accounts('[{"email": "a@atomicmail.io"}, "row-two"]', "json")
        assert [(r.email, r.action) for r in rows] == [("a@atomicmail.io", "new"), ("row-two", "invalid")]

    def test_bad_json_rejected(self):
        with pytest.raises(ValidationError, match="Invalid JSON"):
            parse_accounts("[{not valid]", "json")

    def test_missing_email_column_rejected(self):
        for content, fmt in [
            ("display_name,group\nAlice,Work\n", "csv"),
            ('[{"display_name": "Alice"}]', "json"),
        ]:
            with pytest.raises(ValidationError, match="email"):
                parse_accounts(content, fmt)

    def test_empty_file_rejected(self):
        with pytest.raises(ValidationError, match="empty"):
            parse_accounts("", "csv")
        with pytest.raises(ValidationError, match="No account rows"):
            parse_accounts("email,display_name\n", "csv")
        with pytest.raises(ValidationError, match="No account rows"):
            parse_accounts("[]", "json")

    def test_row_field_limits(self):
        content = json.dumps(
            [
                {"email": "long@atomicmail.io", "display_name": "x" * 121},
                {"email": "ok@atomicmail.io", "display_name": "x" * 120, "notes": "y" * 4000},
            ]
        )
        rows = parse_accounts(content, "json")
        assert rows[0].action == "invalid" and rows[1].action == "new"

    def test_invalid_group_name_marks_row_invalid(self):
        rows = parse_accounts('[{"email": "a@atomicmail.io", "group": "' + "g" * 81 + '"}]', "json")
        assert rows[0].action == "invalid" and "group" in rows[0].message.lower()

    def test_decode_upload_rejects_non_utf8_and_oversize(self):
        with pytest.raises(ValidationError, match="UTF-8"):
            import_service.decode_upload(b"\xff\xfe\x00not utf8")
        with pytest.raises(ValidationError, match="too large"):
            import_service.decode_upload(b"a" * (MAX_IMPORT_BYTES + 1))
        assert import_service.decode_upload(b"\xef\xbb\xbfemail\n") == "email\n"  # BOM stripped

    def test_fmt_from_name(self):
        assert import_service.fmt_from_name("accounts.csv", "[{}]") == "csv"
        assert import_service.fmt_from_name("accounts.json", "email\n") == "json"
        assert import_service.fmt_from_name("upload.txt", "  [{}]") == "json"
        assert import_service.fmt_from_name("upload.txt", "email\na@b.c\n") == "csv"
        assert import_service.fmt_from_name("", "{\"accounts\": []}") == "json"
        # TXT: email first on the line, whitespace separated (never a CSV header).
        assert import_service.fmt_from_name("accounts.txt", "a@atomicmail.io\nb@atomicmail.io\n") == "txt"
        assert import_service.fmt_from_name("creds.txt", "a@atomicmail.io pw extra words\n") == "txt"
        assert import_service.fmt_from_name("", "a@atomicmail.io\n") == "txt"
        assert import_service.fmt_from_name("", "a@atomicmail.io pw\n") == "txt"
        assert import_service.fmt_from_name("", "email,password\na@atomicmail.io,pw\n") == "csv"
        assert import_service.fmt_from_name("", "not an email list") == "csv"

    def test_txt_accounts_one_email_per_line(self, db, state):
        content = "t1@atomicmail.io\n\n  T2@atomicmail.io  \r\nt3@atomicmail.io\r\n"
        rows = parse_accounts(content, "txt")
        assert [(r.row, r.email, r.action) for r in rows] == [
            (1, "t1@atomicmail.io", "new"),
            (3, "t2@atomicmail.io", "new"),
            (4, "t3@atomicmail.io", "new"),
        ]
        # 'email password words…' lines: the email is kept, the password is stored on import, the rest is dropped.
        rows = parse_accounts("x@atomicmail.io Dummy-Pass-1 some-extra-text\nbad-line\n", "txt")
        assert rows[0].email == "x@atomicmail.io" and rows[0].action == "new"
        assert "password will be stored" in rows[0].message.lower()
        dumped = json.dumps([r.__dict__ for r in rows]).lower()
        assert "some-extra-text" not in dumped and "dummy-pass-1" not in dumped
        assert rows[1].action == "invalid" and rows[1].email == "bad-line"
        assert rows[1].message == "Not a valid @atomicmail.io address"

    def test_txt_accounts_garbage_is_rejected(self):
        rows = parse_accounts("not an email list", "txt")
        assert [(r.action, r.email) for r in rows] == [("invalid", "not")]
        with pytest.raises(ValidationError, match="No account rows"):
            parse_accounts("email\n", "csv")  # header-only CSV: no data rows
        with pytest.raises(ValidationError, match="No account rows"):
            parse_accounts("\n\n", "txt")


class TestAccountPreviewAndApply:
    def test_preview_flags_existing_and_new_groups(self, db, state):
        account_service.create_account(db, account_form("exists@atomicmail.io"))
        account_service.ensure_group(db, "Work")
        db.flush()
        content = json.dumps(
            [
                {"email": "exists@atomicmail.io"},
                {"email": "new1@atomicmail.io", "group": "Work"},
                {"email": "new2@atomicmail.io", "group": "Brand New Group"},
                {"email": "new3@atomicmail.io", "group": "brand new group"},
                {"email": "bad"},
            ]
        )
        preview = preview_accounts(db, content, "json")
        assert preview.kind == "accounts" and preview.fmt == "json"
        assert actions(preview.rows) == ["exists", "new", "new", "new", "invalid"]
        assert preview.counts == {"new": 3, "exists": 1, "duplicate": 0, "invalid": 1, "total": 5}
        assert preview.new_groups == ["Brand New Group"]  # "Work" exists already, case-insensitive dedupe
        assert "message" in preview.rows[0] and preview.rows[0]["message"]

    def test_apply_creates_new_rows_groups_and_skips_others(self, db, state):
        account_service.create_account(db, account_form("exists@atomicmail.io"))
        db.flush()
        content = (
            "email,display_name,group,notes,favorite\n"
            "exists@atomicmail.io,Ignored,Work,,\n"
            "new1@atomicmail.io,New One,Clients VIP,hello,true\n"
            "new2@atomicmail.io,New Two,Work,,\n"
            "invalid@gmail.com,Bad,Work,,\n"
            "new1@atomicmail.io,Again,Clients VIP,,\n"
        )
        result = apply_accounts_import(db, content, "csv")
        db.commit()
        assert result == {"imported": 2, "skipped": 3, "invalid": 1, "saved": 0, "failed": 0, "sign_in_ids": []}

        rows = {a.email: a for a in db.scalars(select(Account)).all()}
        assert set(rows) == {"exists@atomicmail.io", "new1@atomicmail.io", "new2@atomicmail.io"}
        assert rows["exists@atomicmail.io"].display_name == ""  # untouched
        new1 = rows["new1@atomicmail.io"]
        assert new1.display_name == "New One" and new1.notes == "hello" and new1.favorite is True and new1.enabled is True
        vip = GroupRepository(db).by_name("Clients VIP")
        work = GroupRepository(db).by_name("Work")
        assert vip is not None and new1.group_id == vip.id
        assert work is not None and rows["new2@atomicmail.io"].group_id == work.id

        events = [r.event for r in db.scalars(select(ActivityLog)).all()]
        assert "accounts_imported" in events

    def test_apply_json_roundtrip_from_export_gets_all_new(self, db, state, tmp_path):
        a = account_service.create_account(
            db, account_form("a@atomicmail.io", display_name="Alpha", description="d", notes="n", new_group="Work", favorite=True)
        )
        account_service.create_account(db, account_form("b@atomicmail.io", display_name="beta"))
        db.commit()
        exported = export_service.accounts_to_json(db.scalars(select(Account).order_by(Account.id)).all())
        assert a.credential_ref is None or a.credential_ref not in exported
        assert all(row["password"] == "" for row in json.loads(exported))  # no stored password -> empty field

        result = apply_accounts_import(db, exported, "json")
        db.commit()
        assert result["imported"] == 0  # all exist already

        # Into a fresh database the same JSON imports every row.
        other_engine = make_engine(tmp_path / "fresh.sqlite3")
        init_db(other_engine)
        with make_session_factory(other_engine)() as other:
            account_service.ensure_default_groups(other, ("Personal", "Work"))
            res = apply_accounts_import(other, exported, "json")
            other.commit()
            assert res == {"imported": 2, "skipped": 0, "invalid": 0, "saved": 0, "failed": 0, "sign_in_ids": []}
            got = {x.email: x for x in other.scalars(select(Account)).all()}
            assert got["a@atomicmail.io"].display_name == "Alpha" and got["a@atomicmail.io"].favorite is True
            assert got["a@atomicmail.io"].group.name == "Work"
        other_engine.dispose()


# --------------------------------------------------------------------------- passwords on the same import


class TestImportWithPasswords:
    def test_preview_never_contains_passwords(self, state):
        add_account(state, "known@atomicmail.io")
        with state.sessions() as db:
            content = json.dumps(
                [
                    {"email": "known@atomicmail.io", "password": TEST_PASSWORD},
                    {"email": "unknown@atomicmail.io", "password": "another-Secret-2"},
                    {"email": "known@atomicmail.io", "password": "duplicate-pass-3"},
                    {"email": "bad-email", "password": "bad-pass-4"},
                    {"email": "nopass@atomicmail.io", "password": ""},
                ]
            )
            preview = preview_accounts(db, content, "json")
        assert preview.kind == "accounts"
        assert actions(preview.rows) == ["exists", "new", "duplicate", "invalid", "new"]
        assert preview.counts == {"new": 2, "exists": 1, "duplicate": 1, "invalid": 1, "total": 5}
        assert preview.password_count == 1  # only the new row that has a password
        dumped = json.dumps(preview.rows).lower()
        for secret in (TEST_PASSWORD, "another-secret-2", "duplicate-pass-3", "bad-pass-4"):
            assert secret.lower() not in dumped
        for row in preview.rows:
            assert "password" not in {k.lower() for k in row}

    def test_txt_preview_drops_seed_words_and_ignores_invalid_password(self, state):
        with state.sessions() as db:
            preview = preview_accounts(
                db, "new@atomicmail.io Dummy-Pass-1 alpha bravo charlie\nbad-email Dummy-Pass-2\n", "txt"
            )
        assert actions(preview.rows) == ["new", "invalid"]
        assert preview.password_count == 1
        assert "password will be stored" in preview.rows[0]["message"].lower()
        assert "not a valid" in preview.rows[1]["message"].lower()
        dumped = json.dumps(preview.rows).lower()
        for secret in ("dummy-pass-1", "dummy-pass-2", "alpha", "bravo", "charlie"):
            assert secret not in dumped

    def test_apply_txt_stores_only_email_and_password(self, state):
        with state.sessions() as db:
            content = "txtimp@atomicmail.io Dummy-Pass-1 alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima\n"
            result = apply_accounts_import(db, content, "txt", state.credentials)
            db.commit()
            row = db.scalar(select(Account).where(Account.email == "txtimp@atomicmail.io"))
            assert row is not None and row.credential_ref is not None
            assert result == {"imported": 1, "skipped": 0, "invalid": 0, "saved": 1, "failed": 0, "sign_in_ids": [row.id]}
            assert state.credentials.get_password(row.credential_ref) == "Dummy-Pass-1"
            for log in db.scalars(select(ActivityLog)).all():
                for word in ("Dummy-Pass-1", "alpha", "bravo", "kilo", "lima"):
                    assert word not in (log.message or "")

    def test_apply_keeps_existing_account_password_untouched(self, state):
        known = add_account(state, "known@atomicmail.io")
        old_ref = save_password(state, known, "Old-Pass-1")
        with state.sessions() as db:
            content = (
                "known@atomicmail.io New-Pass-2 alpha bravo\n"
                "fresh@atomicmail.io Fresh-Pass-3 charlie delta echo\n"
            )
            result = apply_accounts_import(db, content, "txt", state.credentials)
            db.commit()
            fresh = db.scalar(select(Account).where(Account.email == "fresh@atomicmail.io"))
            assert result == {
                "imported": 1, "skipped": 1, "invalid": 0, "saved": 1, "failed": 0, "sign_in_ids": [fresh.id]
            }
            row = db.get(Account, known.id)
            assert row.credential_ref == old_ref
            assert state.credentials.get_password(row.credential_ref) == "Old-Pass-1"
            assert state.credentials.get_password(fresh.credential_ref) == "Fresh-Pass-3"
            events = [r.event for r in db.scalars(select(ActivityLog)).all()]
            assert "accounts_imported" in events
            # Only the fixture's own save_password logged credential_saved; the bulk import adds none.
            assert events.count("credential_saved") == 1
            for log in db.scalars(select(ActivityLog)).all():
                for secret in ("New-Pass-2", "Fresh-Pass-3", "alpha", "bravo", "charlie"):
                    assert secret not in (log.message or "")

    def test_apply_without_credentials_stores_no_password(self, state):
        with state.sessions() as db:
            result = apply_accounts_import(db, "x@atomicmail.io Dummy-Pass-1\n", "txt")
            db.commit()
            row = db.scalar(select(Account).where(Account.email == "x@atomicmail.io"))
            assert result == {"imported": 1, "skipped": 0, "invalid": 0, "saved": 0, "failed": 0, "sign_in_ids": []}
            assert row.credential_ref is None

    def test_apply_with_keyring_failure_counts_failed(self, state):
        with state.sessions() as db:

            class FailsOnce:
                def __init__(self):
                    self.calls = 0
                    self.store = {}

                def set_password(self, ref, password):
                    self.calls += 1
                    if self.calls == 1:
                        raise RuntimeError("store offline")
                    self.store[ref] = password

                def get_password(self, ref):
                    return self.store.get(ref)

            svc = FailsOnce()
            content = (
                f"email,password\n"
                f"known@atomicmail.io,{TEST_PASSWORD}\n"
                "fine@atomicmail.io,Dummy-Pass-2\n"
            )
            result = apply_accounts_import(db, content, "csv", svc)
            db.commit()
            assert result["imported"] == 1 and result["saved"] == 1 and result["failed"] == 1
            assert db.scalar(select(Account).where(Account.email == "known@atomicmail.io")) is None  # failed row not left half-created
            fine = db.scalar(select(Account).where(Account.email == "fine@atomicmail.io"))
            assert fine is not None and fine.credential_ref is not None
            assert result["sign_in_ids"] == [fine.id]
            assert svc.get_password(fine.credential_ref) == "Dummy-Pass-2"


# --------------------------------------------------------------------------- PendingImports


class TestPendingImports:
    def test_put_pop_roundtrip_and_single_use(self):
        pending = PendingImports()
        token = pending.put("accounts", "content-1")
        assert token and isinstance(token, str)
        assert pending.pop(token, "accounts") == "content-1"
        assert pending.pop(token, "accounts") is None  # single use

    def test_kind_mismatch_returns_none(self):
        pending = PendingImports()
        token = pending.put("accounts", "content")
        assert pending.pop(token, "credentials") is None
        assert pending.pop(token, "accounts") is None  # popped even on mismatch

    def test_unknown_and_blank_token_returns_none(self):
        pending = PendingImports()
        assert pending.pop("nope", "accounts") is None
        assert pending.pop("", "accounts") is None
        assert pending.pop(None, "accounts") is None  # type: ignore[arg-type]

    def test_token_is_stripped(self):
        pending = PendingImports()
        token = pending.put("accounts", "c")
        assert pending.pop(f"  {token}  ", "accounts") == "c"

    def test_ttl_expiry(self, monkeypatch):
        pending = PendingImports()
        token = pending.put("accounts", "old")
        real_time = time.time
        monkeypatch.setattr(import_service.time, "time", lambda: real_time() + PendingImports.TTL_SECONDS + 1)
        assert pending.pop(token, "accounts") is None

    def test_ttl_boundary_still_valid(self, monkeypatch):
        pending = PendingImports()
        token = pending.put("accounts", "fresh")
        real_time = time.time
        monkeypatch.setattr(import_service.time, "time", lambda: real_time() + PendingImports.TTL_SECONDS - 5)
        assert pending.pop(token, "accounts") == "fresh"

    def test_expired_items_are_purged_on_put(self, monkeypatch):
        pending = PendingImports()
        real_time = time.time
        stale = pending.put("accounts", "stale")
        monkeypatch.setattr(import_service.time, "time", lambda: real_time() + PendingImports.TTL_SECONDS + 1)
        fresh = pending.put("accounts", "fresh")
        assert stale not in pending._items and fresh in pending._items

    def test_max_items_evicts_oldest(self):
        pending = PendingImports()
        tokens = [pending.put("accounts", f"c{i}") for i in range(PendingImports.MAX_ITEMS + 5)]
        assert len(pending._items) <= PendingImports.MAX_ITEMS
        assert tokens[0] not in pending._items
        assert tokens[-1] in pending._items


# --------------------------------------------------------------------------- export service


class TestExportService:
    def test_csv_header_and_password_included_without_ref(self, state):
        acc = add_account(state, "a@atomicmail.io", display_name="Alice", description="desc", notes="notes", favorite=True)
        b = add_account(state, "b@atomicmail.io", new_group="Work")
        ref = save_password(state, acc, TEST_PASSWORD)
        with state.sessions() as db:
            accounts = db.scalars(select(Account).order_by(Account.id)).all()
            passwords = {a.id: export_service.password_for(a, state.credentials) for a in accounts}
            text = export_service.accounts_to_csv(accounts, passwords)
        first_line = text.splitlines()[0]
        assert first_line == "email,password,display_name,group,description,notes,favorite"
        assert list(EXPORT_FIELDS) == ["email", "password", "display_name", "group", "description", "notes", "favorite"]
        assert ref not in text
        parsed = list(csv.DictReader(io.StringIO(text)))
        assert parsed[0] == {
            "email": "a@atomicmail.io", "password": TEST_PASSWORD, "display_name": "Alice", "group": "",
            "description": "desc", "notes": "notes", "favorite": "True",
        }
        assert parsed[1]["email"] == "b@atomicmail.io" and parsed[1]["password"] == ""
        assert parsed[1]["group"] == "Work" and parsed[1]["favorite"] == "False"
        _ = b

    def test_json_export_fields_and_password(self, state):
        acc = add_account(state, "a@atomicmail.io", favorite=True)
        ref = save_password(state, acc)
        with state.sessions() as db:
            accounts = db.scalars(select(Account)).all()
            text = export_service.accounts_to_json(
                accounts, {a.id: export_service.password_for(a, state.credentials) for a in accounts}
            )
        data = json.loads(text)
        assert data == [
            {"email": "a@atomicmail.io", "password": TEST_PASSWORD, "display_name": "", "group": "",
             "description": "", "notes": "", "favorite": True}
        ]
        assert ref not in text

    def test_txt_export_one_email_password_line_per_account(self, state):
        acc = add_account(state, "a@atomicmail.io")
        add_account(state, "b@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        with state.sessions() as db:
            accounts = db.scalars(select(Account).order_by(Account.id)).all()
            passwords = {a.id: export_service.password_for(a, state.credentials) for a in accounts}
            text = export_service.accounts_to_txt(accounts, passwords)
        assert text == f"a@atomicmail.io {TEST_PASSWORD}\nb@atomicmail.io\n"
        assert export_service.parse_format("TXT") == "txt"
        assert export_service.parse_format("bogus") == "csv"
        assert export_service.parse_format(None) == "csv"

    def test_export_filename_unique_shape(self):
        name = export_service.export_filename("csv")
        assert name.startswith("atomicmail-accounts-") and name.endswith(".csv")
        assert len(name) == len("atomicmail-accounts-YYYYMMDD-HHMMSS.csv")

    def test_parse_ids(self):
        assert parse_ids("1,2, 3") == [1, 2, 3]
        assert parse_ids(" 5 , x, -1, 0, 7, 7 ,") == [5, 0, 7, 7]
        assert parse_ids("") == []
        assert parse_ids(None) == []
        assert parse_ids("abc") == []


# --------------------------------------------------------------------------- web routes


@pytest.fixture
def web(make_client, memory_keyring, tmp_path, monkeypatch):
    # Import confirm now starts Auto sign in for accounts whose password was stored; web tests have no fake
    # browser, so stub the post-import sign-in loop. Real behaviour is covered by service-level FakePlaywright tests.
    async def no_browser_auto_login(db, browser, credentials, accounts):
        return {"signed_in": 0, "attention": 0}

    monkeypatch.setattr("app.routers.imports.session_service.auto_login_imported", no_browser_auto_login)
    with make_client(settings=make_settings(), keyring_backend=memory_keyring) as client:
        yield client


def state_of(client):
    return client.app.state.amm


def test_get_import_page_has_forms_and_csrf_meta(web):
    resp = csrf_get(web, "/import")
    assert resp.status_code == 200
    assert "csrf-token" in resp.text
    assert 'name="csrf_token"' in resp.text
    assert 'action="/import/accounts"' in resp.text
    # One import form only: the separate Credentials (passwords) page is gone.
    assert "Credentials (passwords)" not in resp.text and "/import/credentials" not in resp.text


def test_get_export_page_contains_form(web):
    resp = csrf_get(web, "/export")
    assert resp.status_code == 200
    assert "<form" in resp.text.lower()
    assert 'name="fmt"' in resp.text


def test_post_import_accounts_file_upload_preview_and_confirm(web):
    state = state_of(web)
    csv_bytes = (
        b"email,display_name,group\n"
        b"imp1@atomicmail.io,Import One,NewGroup\n"
        b"imp2@atomicmail.io,Import Two,\n"
        b"bad@gmail.com,Bad,\n"
    )
    resp = csrf_post(
        web,
        "/import/accounts",
        files={"file": ("accounts.csv", csv_bytes, "text/csv")},
    )
    assert resp.status_code == 200, resp.text[:400]
    assert "imp1@atomicmail.io" in resp.text
    token = parse_hidden_token(resp.text)

    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    assert "level=error" not in confirm.headers["location"]

    with state.sessions() as db:
        emails = sorted(a.email for a in db.scalars(select(Account)).all())
        assert emails == ["imp1@atomicmail.io", "imp2@atomicmail.io"]
        one = db.scalar(select(Account).where(Account.email == "imp1@atomicmail.io"))
        assert one.display_name == "Import One" and one.group is not None and one.group.name == "NewGroup"
        assert "accounts_imported" in [r.event for r in db.scalars(select(ActivityLog)).all()]

    # Re-using the token must not import anything again.
    replay = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert replay.status_code == 303
    assert "level=error" in replay.headers["location"]
    with state.sessions() as db:
        assert account_count(db) == 2


def test_post_import_accounts_content_textarea_json(web):
    state = state_of(web)
    content = json.dumps({"accounts": [{"email": "txt@atomicmail.io", "favorite": True}]})
    resp = csrf_post(web, "/import/accounts", data={"content": content})
    assert resp.status_code == 200, resp.text[:400]
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    with state.sessions() as db:
        rows = db.scalars(select(Account)).all()
        assert [r.email for r in rows] == ["txt@atomicmail.io"] and rows[0].favorite is True


def test_post_import_accounts_invalid_content_stays_on_page_with_error(web):
    state = state_of(web)
    resp = csrf_post(web, "/import/accounts", data={"content": "not an email list"})
    if resp.status_code == 303:
        assert "level=error" in resp.headers["location"]
    else:
        assert resp.status_code == 400
        assert parse_hidden_token_safe(resp.text) is None
        assert "role=\"alert\"" in resp.text or 'class="alert' in resp.text
    with state.sessions() as db:
        assert account_count(db) == 0


def parse_hidden_token_safe(html: str) -> str | None:
    try:
        return parse_hidden_token(html)
    except AssertionError:
        return None


def test_post_import_accounts_rejects_bad_token_without_importing(web):
    state = state_of(web)
    resp = csrf_post(web, "/import/accounts/confirm", data={"token": "definitely-not-a-token"})
    assert resp.status_code == 303
    assert "level=error" in resp.headers["location"]
    with state.sessions() as db:
        assert account_count(db) == 0


def test_import_with_password_auto_signs_in_with_no_stale_row_state(web, monkeypatch):
    """The real auto_login_imported loop (not a stub) must see the committed credential_ref in a pooled session."""
    from app.services import session_service

    # Keep the real auto_login_imported loop; stub only the per-account browser sign-in.
    monkeypatch.undo()  # drop the web fixture's no-op stub
    seen = []
    real_auto_login = session_service.auto_login

    async def fake_auto_login(db, account, browser, credentials):
        seen.append((account.email, account.credential_ref, credentials.get_password(account.credential_ref or "")))
        return {"outcome": "logged_in", "message": "ok"}

    async def open_noop(*args, **kwargs):
        return None

    monkeypatch.setattr(session_service, "auto_login", fake_auto_login)
    monkeypatch.setattr(session_service, "open_account", open_noop)
    assert real_auto_login is not fake_auto_login

    resp = csrf_post(web, "/import/accounts", data={"content": "stale@atomicmail.io Stale-Pass-1 alpha bravo\n"})
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    decoded = unquote_plus(confirm.headers["location"])
    assert "Auto sign in: 1 signed in, 0 need attention" in decoded
    assert seen and seen[0][0] == "stale@atomicmail.io" and seen[0][1] and seen[0][2] == "Stale-Pass-1"
    assert "Stale-Pass-1" not in decoded


def test_import_without_group_uses_default_group(web):
    state = state_of(web)
    resp = csrf_post(web, "/import/accounts", data={"content": "defgrp@atomicmail.io\n"})
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    with state.sessions() as db:
        row = db.scalar(select(Account).where(Account.email == "defgrp@atomicmail.io"))
        assert row is not None and row.group is not None and row.group.name == "Personal"


def test_csv_import_with_password_preview_hides_password_and_confirm_stores(web, monkeypatch):
    state = state_of(web)
    calls = []

    async def fake_auto_login(db, browser, credentials, accounts):
        calls.append([a.email for a in accounts])
        return {"signed_in": 1, "attention": 0}

    monkeypatch.setattr("app.routers.imports.session_service.auto_login_imported", fake_auto_login)
    content = (
        f"email,password\ncredimp@atomicmail.io,{TEST_PASSWORD}\nnewcred@atomicmail.io,new-Secret-77\n"
        "bad-email,bad-Secret-88\n"
    )
    resp = csrf_post(web, "/import/accounts", data={"content": content})
    assert resp.status_code == 200, resp.text[:400]
    for secret in (TEST_PASSWORD, "new-Secret-77", "bad-Secret-88"):
        assert secret not in resp.text
    assert "<strong>2</strong> with password" in resp.text
    token = parse_hidden_token(resp.text)

    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    location = confirm.headers["location"]
    decoded = unquote_plus(location)
    assert "level=success" in location
    assert "Imported 2 account(s)" in decoded and "Stored 2 password(s)" in decoded
    assert "Auto sign in: 1 signed in, 0 need attention" in decoded
    assert sorted(calls[0]) == ["credimp@atomicmail.io", "newcred@atomicmail.io"]  # not the invalid row
    for secret in (TEST_PASSWORD, "new-Secret-77", "bad-Secret-88"):
        assert secret not in location
    follow = web.get(location)
    assert "Auto sign in: 1 signed in" in follow.text
    assert TEST_PASSWORD not in follow.text
    with state.sessions() as db:
        rows = {a.email: a for a in db.scalars(select(Account)).all()}
        assert set(rows) == {"credimp@atomicmail.io", "newcred@atomicmail.io"}
        assert state.credentials.get_password(rows["credimp@atomicmail.io"].credential_ref) == TEST_PASSWORD
        assert state.credentials.get_password(rows["newcred@atomicmail.io"].credential_ref) == "new-Secret-77"
        for log in db.scalars(select(ActivityLog)).all():
            for secret in (TEST_PASSWORD, "new-Secret-77", "bad-Secret-88"):
                assert secret not in (log.message or "")

    replay = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert replay.status_code == 303
    assert "level=error" in replay.headers["location"]


def test_txt_paste_preview_confirm_stores_password_and_auto_signs_in(web, monkeypatch):
    state = state_of(web)
    content = (
        "txtweb@atomicmail.io Dummy-Pass-1 alpha bravo charlie\r\n"
        "\r\n"
        "txtweb2@atomicmail.io Dummy-Pass-2 delta echo foxtrot\r\n"
        "bad-line Dummy-Pass-3 golf hotel\r\n"
    )
    calls = []

    async def fake_auto_login(db, browser, credentials, accounts):
        calls.append([a.email for a in accounts])
        return {"signed_in": 1, "attention": 1}

    monkeypatch.setattr("app.routers.imports.session_service.auto_login_imported", fake_auto_login)

    # Detected as TXT from the pasted content alone (no filename).
    resp = csrf_post(web, "/import/accounts", data={"content": content})
    assert resp.status_code == 200, resp.text[:400]
    assert "detected format: <strong>TXT</strong>" in resp.text
    assert "<strong>2</strong> with password" in resp.text
    for secret in ("Dummy-Pass-1", "Dummy-Pass-2", "Dummy-Pass-3", "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"):
        assert secret not in resp.text
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    location = confirm.headers["location"]
    decoded = unquote_plus(location)
    assert "level=warning" in location  # 1 account needs attention
    assert "Imported 2 account(s)" in decoded and "Stored 2 password(s)" in decoded
    assert "Auto sign in: 1 signed in, 1 need attention" in decoded
    assert calls == [["txtweb@atomicmail.io", "txtweb2@atomicmail.io"]]
    for secret in ("Dummy-Pass-1", "Dummy-Pass-2", "Dummy-Pass-3", "alpha", "bravo", "charlie", "delta", "comma"):
        assert secret not in location
    with state.sessions() as db:
        rows = {a.email: a for a in db.scalars(select(Account)).all()}
        assert state.credentials.get_password(rows["txtweb@atomicmail.io"].credential_ref) == "Dummy-Pass-1"
        assert state.credentials.get_password(rows["txtweb2@atomicmail.io"].credential_ref) == "Dummy-Pass-2"
        for log in db.scalars(select(ActivityLog)).all():
            for secret in ("Dummy-Pass-1", "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"):
                assert secret not in (log.message or "")


def test_txt_upload_file_and_attention_warning(web, monkeypatch):
    async def fake_auto_login(db, browser, credentials, accounts):
        return {"signed_in": 0, "attention": len(accounts)}

    monkeypatch.setattr("app.routers.imports.session_service.auto_login_imported", fake_auto_login)
    raw = b"txtfile@atomicmail.io Dummy-Pass-9 golf hotel india juliet kilo lima\r\n"
    resp = csrf_post(web, "/import/accounts", files={"file": ("my-accounts.txt", raw, "text/plain")})
    assert resp.status_code == 200, resp.text[:400]
    assert "Dummy-Pass-9" not in resp.text and "golf" not in resp.text and "lima" not in resp.text
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    location = confirm.headers["location"]
    assert "level=warning" in location
    assert "Auto sign in: 0 signed in, 1 need attention" in unquote_plus(location)
    assert "Dummy-Pass-9" not in location and "golf" not in location
    with state_of(web).sessions() as db:
        row = db.scalar(select(Account).where(Account.email == "txtfile@atomicmail.io"))
        assert state_of(web).credentials.get_password(row.credential_ref) == "Dummy-Pass-9"


def test_accounts_txt_paste_accepts_email_password_words_lines(web, monkeypatch):
    state = state_of(web)
    calls = []

    async def fake_auto_login(db, browser, credentials, accounts):
        calls.append([a.email for a in accounts])
        return {"signed_in": 1, "attention": 0}

    monkeypatch.setattr("app.routers.imports.session_service.auto_login_imported", fake_auto_login)
    resp = csrf_post(
        web,
        "/import/accounts",
        data={
            "content": "txtacc1@atomicmail.io\ntxtacc2@atomicmail.io Dummy-Pass-1 alpha bravo charlie\n\nnot-an-email\n"
        },
    )
    assert resp.status_code == 200, resp.text[:400]
    assert "detected format: <strong>TXT</strong>" in resp.text
    assert "<strong>1</strong> with password" in resp.text
    for secret in ("Dummy-Pass-1", "alpha", "bravo", "charlie"):
        assert secret not in resp.text
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    assert calls == [["txtacc2@atomicmail.io"]]  # only the new account that got a password
    with state.sessions() as db:
        rows = db.scalars(select(Account).order_by(Account.id)).all()
        assert [(r.email, r.credential_ref is not None) for r in rows] == [
            ("txtacc1@atomicmail.io", False),
            ("txtacc2@atomicmail.io", True),
        ]
        assert state.credentials.get_password(rows[1].credential_ref) == "Dummy-Pass-1"


def test_import_without_passwords_does_not_start_auto_sign_in(web, monkeypatch):
    calls = []

    async def fake_auto_login(db, browser, credentials, accounts):
        calls.append(accounts)
        return {"signed_in": 0, "attention": 0}

    monkeypatch.setattr("app.routers.imports.session_service.auto_login_imported", fake_auto_login)
    resp = csrf_post(web, "/import/accounts", data={"content": "email\nplain@atomicmail.io\n"})
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    decoded = unquote_plus(confirm.headers["location"])
    assert "Imported 1 account(s)" in decoded
    assert "password" not in decoded.lower() and "Auto sign in" not in decoded
    assert calls == []


def db_account(client, account_id: int):
    with client.app.state.amm.sessions() as db:
        row = db.get(Account, account_id)
        db.expunge(row)
        return row


def test_json_import_with_password_upload_file(web):
    state = state_of(web)
    resp = csrf_post(
        web,
        "/import/accounts",
        files={"file": ("creds.json", json.dumps([{"email": "filecred@atomicmail.io", "password": TEST_PASSWORD}]), "application/json")},
    )
    assert resp.status_code == 200
    assert TEST_PASSWORD not in resp.text
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    assert "level=error" not in confirm.headers["location"]
    with state.sessions() as db:
        row = db.scalar(select(Account).where(Account.email == "filecred@atomicmail.io"))
        assert row is not None and row.credential_ref is not None
        assert state.credentials.get_password(row.credential_ref) == TEST_PASSWORD


def test_existing_account_import_skips_row_and_keeps_stored_password(web, monkeypatch):
    state = state_of(web)
    acc = add_account(state, "kind@atomicmail.io")
    old_ref = save_password(state, acc, "Old-Pass-1")
    calls = []

    async def fake_auto_login(db, browser, credentials, accounts):
        calls.append(accounts)
        return {"signed_in": 0, "attention": 0}

    monkeypatch.setattr("app.routers.imports.session_service.auto_login_imported", fake_auto_login)
    resp = csrf_post(web, "/import/accounts", data={"content": "kind@atomicmail.io New-Pass-2 alpha bravo\n"})
    assert "New-Pass-2" not in resp.text and "alpha" not in resp.text
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    assert "Imported 0 account(s)" in unquote_plus(confirm.headers["location"])
    assert calls == []
    row = db_account(web, acc.id)
    assert row.credential_ref == old_ref
    assert state.credentials.get_password(row.credential_ref) == "Old-Pass-1"


def test_import_confirm_survives_auto_sign_in_failure(web, monkeypatch):
    state = state_of(web)

    async def broken_auto_login(db, browser, credentials, accounts):
        raise RuntimeError("browser failed to start")

    monkeypatch.setattr("app.routers.imports.session_service.auto_login_imported", broken_auto_login)
    resp = csrf_post(web, "/import/accounts", data={"content": "survive@atomicmail.io Dummy-Pass-1\n"})
    token = parse_hidden_token(resp.text)
    confirm = csrf_post(web, "/import/accounts/confirm", data={"token": token})
    assert confirm.status_code == 303
    location = confirm.headers["location"]
    assert "level=warning" in location
    assert "Auto sign in could not start" in unquote_plus(location)
    with state.sessions() as db:
        row = db.scalar(select(Account).where(Account.email == "survive@atomicmail.io"))
        assert row is not None and row.credential_ref is not None
        assert state.credentials.get_password(row.credential_ref) == "Dummy-Pass-1"


def test_export_preview_then_download_csv_json_txt_with_passwords(web):
    state = state_of(web)
    a = add_account(state, "exp@atomicmail.io", display_name="Exporter", favorite=True)
    b = add_account(state, "other@atomicmail.io")
    ref = save_password(state, a, TEST_PASSWORD)

    # The legacy direct-download link only sends you to the preview page; nothing is written before confirming.
    legacy = csrf_get(web, "/accounts/export?fmt=csv")
    assert legacy.status_code == 303
    assert legacy.headers["location"] == "/export?fmt=csv"
    preview = csrf_get(web, legacy.headers["location"])
    assert preview.status_code == 200
    assert "Preview" in preview.text and "exp@atomicmail.io" in preview.text
    assert TEST_PASSWORD not in preview.text  # preview never shows the password value
    assert "Included" in preview.text and "None stored" in preview.text
    assert 'action="/export/download"' in preview.text
    assert "attachment" not in preview.headers.get("content-disposition", "")

    csv_resp = csrf_post(web, "/export/download", data={"fmt": "csv"})
    assert csv_resp.status_code == 200
    assert csv_resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in csv_resp.headers["content-disposition"]
    assert ".csv" in csv_resp.headers["content-disposition"]
    assert csv_resp.headers.get("cache-control") == "no-store"
    assert csv_resp.text.splitlines()[0] == "email,password,display_name,group,description,notes,favorite"
    assert TEST_PASSWORD in csv_resp.text and ref not in csv_resp.text
    rows = {r["email"]: r for r in csv.DictReader(io.StringIO(csv_resp.text))}
    assert rows["exp@atomicmail.io"]["password"] == TEST_PASSWORD
    assert rows["other@atomicmail.io"]["password"] == ""

    json_resp = csrf_post(web, "/export/download", data={"fmt": "json"})
    assert json_resp.status_code == 200
    assert json_resp.headers["content-type"].startswith("application/json")
    assert "attachment" in json_resp.headers["content-disposition"]
    data = {row["email"]: row for row in json_resp.json()}
    assert data["exp@atomicmail.io"]["password"] == TEST_PASSWORD and data["other@atomicmail.io"]["password"] == ""
    assert ref not in json_resp.text

    txt_resp = csrf_post(web, "/export/download", data={"fmt": "txt"})
    assert txt_resp.status_code == 200
    assert txt_resp.headers["content-type"].startswith("text/plain")
    assert ".txt" in txt_resp.headers["content-disposition"]
    assert txt_resp.text == f"exp@atomicmail.io {TEST_PASSWORD}\nother@atomicmail.io\n"

    only_a = csrf_post(web, "/export/download", data={"fmt": "txt", "ids": str(a.id)})
    assert only_a.text == f"exp@atomicmail.io {TEST_PASSWORD}\n"
    only_b_json = csrf_post(web, "/export/download", data={"fmt": "json", "ids": f"{b.id},99999"})
    assert [row["email"] for row in only_b_json.json()] == ["other@atomicmail.io"]


def test_post_export_form_shows_preview_then_downloads_group_filter(web):
    state = state_of(web)
    with state.sessions() as db:
        work = account_service.ensure_group(db, "Work")
        db.commit()
        work_id = work.id
    w1 = add_account(state, "w1@atomicmail.io", group_id=work_id)
    add_account(state, "p1@atomicmail.io")
    save_password(state, w1, TEST_PASSWORD)

    submitted = csrf_post(web, "/export", data={"fmt": "txt", "group_id": str(work_id)})
    assert submitted.status_code == 303
    assert submitted.headers["location"] == f"/export?fmt=txt&group_id={work_id}"
    preview = csrf_get(web, submitted.headers["location"])
    assert preview.status_code == 200
    assert "w1@atomicmail.io" in preview.text and "p1@atomicmail.io" not in preview.text
    assert TEST_PASSWORD not in preview.text
    assert '<option value="txt" selected>' in preview.text

    txt_resp = csrf_post(web, "/export/download", data={"fmt": "txt", "group_id": str(work_id)})
    assert txt_resp.status_code == 200
    assert txt_resp.text == f"w1@atomicmail.io {TEST_PASSWORD}\n"
    json_resp = csrf_post(web, "/export/download", data={"fmt": "json", "group_id": str(work_id)})
    assert [r["email"] for r in json_resp.json()] == ["w1@atomicmail.io"]
    assert json_resp.json()[0]["password"] == TEST_PASSWORD


def test_bulk_export_action_redirects_to_preview(web):
    state = state_of(web)
    a = add_account(state, "bulkexp1@atomicmail.io")
    add_account(state, "bulkexp2@atomicmail.io")
    for action, fmt in (("export_csv", "csv"), ("export_json", "json"), ("export_txt", "txt")):
        resp = csrf_post(web, "/accounts/bulk", data={"ids": str(a.id), "action": action})
        assert resp.status_code == 303
        assert resp.headers["location"] == f"/export?fmt={fmt}&ids={a.id}"
    preview = csrf_get(web, "/export?fmt=txt&ids=" + str(a.id))
    assert preview.status_code == 200 and "bulkexp1@atomicmail.io" in preview.text
    assert "bulkexp2@atomicmail.io" not in preview.text


def test_import_export_pages_require_csrf_for_posts(web):
    state = state_of(web)
    assert web.post("/import/accounts", data={"content": "email\na@atomicmail.io\n"}, follow_redirects=False).status_code == 403
    assert web.post("/import/accounts/confirm", data={"token": "x"}, follow_redirects=False).status_code == 403
    assert web.post("/export", data={"fmt": "csv"}, follow_redirects=False).status_code == 403
    assert web.post("/export/download", data={"fmt": "csv"}, follow_redirects=False).status_code == 403
    with state.sessions() as db:
        assert account_count(db) == 0
