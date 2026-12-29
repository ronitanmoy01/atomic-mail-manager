"""Encrypted backup create/decrypt/list/restore and the backup HTTP routes."""

from __future__ import annotations

import json

import pytest
from conftest import (
    TEST_PASSWORD,
    account_form,
    add_account,
    csrf_get,
    csrf_post,
    save_password,
)
from sqlalchemy import func, select

from app.models import Account, ActivityLog, Group
from app.repositories import GroupRepository
from app.security import MasterKey
from app.services import account_service, backup_service
from app.services.backup_service import (
    BACKUP_FORMAT,
    BACKUP_SUFFIX,
    create_backup,
    decrypt_backup,
    list_backups,
    read_backup,
    restore_backup,
)
from app.services.errors import ValidationError


def mk_backup(state, backup_dir=None):
    """create_backup on a committed, closed session (a bare state.sessions() locks the DB)."""
    with state.sessions() as db:
        try:
            return create_backup(db, state.credentials, state.master_key, backup_dir or state.backup_dir)
        finally:
            db.commit()


def do_restore(state, content):
    with state.sessions() as db:
        try:
            return restore_backup(db, state.credentials, state.master_key, content)
        finally:
            db.commit()


def seed(state, password: str = TEST_PASSWORD):
    """One account with credential in a custom group, one plain account, one disabled account."""
    with state.sessions() as db:
        a = account_service.create_account(
            db, account_form("alice@atomicmail.io", display_name="Alice", description="d", notes="n", new_group="Clients", favorite=True)
        )
        b = account_service.create_account(db, account_form("bob@atomicmail.io", display_name="Bob", new_group="Work"))
        c = account_service.create_account(db, account_form("carol@atomicmail.io", enabled=False))
        account_service.save_credential(db, a, password, state.credentials)
        db.commit()
        return a.id, b.id, c.id


# --------------------------------------------------------------------------- create / decrypt


class TestCreateAndDecrypt:
    def test_create_backup_file_is_encrypted_envelope(self, state):
        seed(state)
        with state.sessions() as db:
            path = create_backup(db, state.credentials, state.master_key, state.backup_dir)
            db.commit()
        assert path.exists()
        assert path.name.startswith("amm-backup-") and path.name.endswith(BACKUP_SUFFIX)
        assert path.parent == state.paths.backups
        text = path.read_text(encoding="utf-8")
        # Nothing readable leaks: no password, no email, no group/name plaintext.
        for needle in (TEST_PASSWORD, "alice@atomicmail.io", "bob@atomicmail.io", "Alice", "Clients", "notes"):
            assert needle not in text, f"{needle!r} leaked into backup text"
        envelope = json.loads(text)
        assert envelope["format"] == BACKUP_FORMAT
        assert envelope["version"] == backup_service.BACKUP_VERSION
        assert envelope["ciphertext"] and envelope["created_at"]

    def test_decrypt_roundtrip_returns_payload(self, state):
        seed(state)
        with state.sessions() as db:
            path = create_backup(db, state.credentials, state.master_key, state.backup_dir)
        payload = decrypt_backup(path.read_text(encoding="utf-8"), state.master_key)
        assert payload["format"] == BACKUP_FORMAT
        emails = {a["email"] for a in payload["accounts"]}
        assert emails == {"alice@atomicmail.io", "bob@atomicmail.io", "carol@atomicmail.io"}
        alice = next(a for a in payload["accounts"] if a["email"] == "alice@atomicmail.io")
        assert alice["display_name"] == "Alice" and alice["group"] == "Clients" and alice["favorite"] is True
        carol = next(a for a in payload["accounts"] if a["email"] == "carol@atomicmail.io")
        assert carol["enabled"] is False
        assert payload["credentials"] == {"alice@atomicmail.io": TEST_PASSWORD}
        assert "Clients" in {g["name"] for g in payload["groups"]}
        for a in payload["accounts"]:
            assert "password" not in a

    def test_backup_logs_activity_without_secrets(self, state):
        seed(state)
        with state.sessions() as db:
            create_backup(db, state.credentials, state.master_key, state.backup_dir)
            db.commit()
        with state.sessions() as db:
            rows = db.scalars(select(ActivityLog).where(ActivityLog.event == "backup_created")).all()
            assert len(rows) == 1
            assert "3 accounts" in rows[0].message and "1 credentials" in rows[0].message
            assert TEST_PASSWORD not in rows[0].message
            assert "alice@atomicmail.io" not in rows[0].message

    def test_backup_dir_created_if_missing(self, state, tmp_path):
        target = tmp_path / "nested" / "backups"
        with state.sessions() as db:
            path = create_backup(db, state.credentials, state.master_key, target)
        assert path.parent == target and target.is_dir()

    def test_corrupt_or_wrong_backup_raises_validation_error(self, state, tmp_path):
        with state.sessions() as db:
            good = create_backup(db, state.credentials, state.master_key, state.backup_dir)
        text = good.read_text(encoding="utf-8")
        envelope = json.loads(text)

        with pytest.raises(ValidationError, match="not an AMM backup"):
            decrypt_backup("this is not json", state.master_key)
        with pytest.raises(ValidationError, match="not an AMM backup"):
            decrypt_backup('{"format": "other", "ciphertext": "x"}', state.master_key)
        with pytest.raises(ValidationError, match="not an AMM backup"):
            decrypt_backup('{"format": "amm-backup"}', state.master_key)

        bad_version = dict(envelope, version=999)
        with pytest.raises(ValidationError, match="Unsupported backup version"):
            decrypt_backup(json.dumps(bad_version), state.master_key)

        tampered = dict(envelope, ciphertext=envelope["ciphertext"][:-6] + "AAAAAA")
        with pytest.raises(ValidationError, match="could not be decrypted"):
            decrypt_backup(json.dumps(tampered), state.master_key)

        other_key = MasterKey(tmp_path / "different.key")
        with pytest.raises(ValidationError, match="could not be decrypted"):
            decrypt_backup(text, other_key)

    def test_truncated_ciphertext_raises_validation_error(self, state, tmp_path):
        with state.sessions() as db:
            create_backup(db, state.credentials, state.master_key, state.backup_dir)
        with pytest.raises(ValidationError):
            decrypt_backup('{"format": "amm-backup", "version": 1, "ciphertext": "short"}', state.master_key)


# --------------------------------------------------------------------------- restore


class TestRestore:
    def test_restore_into_fresh_db_readds_accounts_groups_and_credentials(self, state, make_state):
        seed(state)
        path = mk_backup(state, state.backup_dir)
        content = path.read_text(encoding="utf-8")

        # Same master key file (the key is tied to data_dir/master.key), brand-new DB and brand-new vault.
        fresh_dir = state.paths.data_dir.parent / "fresh"
        fresh_dir.mkdir(parents=True, exist_ok=True)
        (fresh_dir / "master.key").write_bytes((state.paths.data_dir / "master.key").read_bytes())
        from app.runtime import build_state

        fresh = build_state(fresh_dir, state.settings)
        result = do_restore(fresh, content)
        with fresh.sessions() as db:
            db.commit()
            accounts = {a.email: a for a in db.scalars(select(Account)).all()}
            assert set(accounts) == {"alice@atomicmail.io", "bob@atomicmail.io", "carol@atomicmail.io"}
            alice = accounts["alice@atomicmail.io"]
            assert alice.display_name == "Alice" and alice.favorite is True
            assert alice.group is not None and alice.group.name == "Clients"
            assert accounts["bob@atomicmail.io"].group.name == "Work"
            assert accounts["carol@atomicmail.io"].enabled is False
            assert alice.credential_ref is not None
            assert "password" not in (alice.credential_ref or "").lower()

        assert result == {"added": 3, "skipped": 0, "credentials_added": 1}
        assert fresh.credentials.get_password(alice.credential_ref) == TEST_PASSWORD
        vault_file = fresh_dir / "credentials.vault"
        assert alice.credential_ref in json.loads(vault_file.read_text(encoding="utf-8"))
        assert TEST_PASSWORD not in vault_file.read_text(encoding="utf-8")

        # Profile sequence keeps counting after restored accounts (never reuses dirs).
        with fresh.sessions() as db:
            nxt = account_service.create_account(db, account_form("dave@atomicmail.io"))
            db.commit()
            assert nxt.profile_seq == 4 and nxt.profile_id == "account_004"
            restored_ids = sorted(a.profile_seq for a in db.scalars(select(Account).where(Account.email != "dave@atomicmail.io")).all())
            assert restored_ids == [1, 2, 3]

    def test_restore_skips_existing_emails_case_insensitively(self, state):
        seed(state)
        content = mk_backup(state, state.backup_dir).read_text(encoding="utf-8")
        result = do_restore(state, content)
        assert result == {"added": 0, "skipped": 3, "credentials_added": 0}
        with state.sessions() as db:
            assert db.scalar(select(func.count(Account.id))) == 3
            # Existing account was not overwritten.
            assert db.scalar(select(Account).where(Account.email == "alice@atomicmail.io")).display_name == "Alice"

    def test_restore_partial_skips_existing_and_adds_new(self, state, tmp_path):
        seed(state)
        original = mk_backup(state, state.backup_dir).read_text(encoding="utf-8")
        with state.sessions() as db:
            alice = db.scalar(select(Account).where(Account.email == "alice@atomicmail.io"))
            account_service.delete_account(db, alice, state.credentials, state.paths.profiles)
            db.commit()
        result = do_restore(state, original)
        assert result == {"added": 1, "skipped": 2, "credentials_added": 1}
        with state.sessions() as db:
            alice = db.scalar(select(Account).where(Account.email == "alice@atomicmail.io"))
            assert alice is not None and alice.credential_ref is not None
            assert state.credentials.get_password(alice.credential_ref) == TEST_PASSWORD
            events = [r.event for r in db.scalars(select(ActivityLog)).all()]
            assert "backup_restored" in events

    def test_restore_creates_missing_groups_from_backup(self, state):
        seed(state)
        content = mk_backup(state, state.backup_dir).read_text(encoding="utf-8")
        with state.sessions() as db:
            for account in db.scalars(select(Account)).all():
                account_service.delete_account(db, account, state.credentials, state.paths.profiles)
            db.commit()
        result = do_restore(state, content)
        assert result["added"] == 3
        with state.sessions() as db:
            names = {g.name for g in db.scalars(select(Group)).all()}
            assert {"Clients", "Work", "Personal"} <= names
            assert db.scalar(select(Account).where(Account.email == "alice@atomicmail.io")).group.name == "Clients"

    def test_restore_rejects_corrupt_content(self, state):
        with pytest.raises(ValidationError):
            do_restore(state, "garbage")


# --------------------------------------------------------------------------- listing / file names


class TestBackupsListing:
    def test_list_backups_empty_when_dir_missing(self, tmp_path):
        assert list_backups(tmp_path / "missing") == []

    def test_list_backups_newest_first_with_metadata(self, state):
        p1 = mk_backup(state, state.backup_dir)
        p2 = mk_backup(state, state.backup_dir)
        (state.backup_dir / "notes.txt").write_text("ignored", encoding="utf-8")
        (state.backup_dir / "fake.ammbak.bak").write_text("ignored", encoding="utf-8")
        items = list_backups(state.backup_dir)
        assert [i["name"] for i in items] == [p2.name, p1.name]
        assert all(set(i) >= {"name", "size", "modified"} for i in items)
        assert items[0]["size"] == p2.stat().st_size and items[0]["size"] > 0

    def test_state_backups_and_backup_dir_override(self, state, tmp_path):
        mk_backup(state, state.backup_dir)
        assert [b["name"] for b in state.backups()] == [b["name"] for b in list_backups(state.paths.backups)]
        custom = tmp_path / "custom backups"
        state.settings.backup_dir = str(custom)
        assert state.backup_dir == custom
        assert state.backups() == []
        p = mk_backup(state, state.backup_dir)
        assert p.parent == custom
        assert [b["name"] for b in state.backups()] == [p.name]
        state.settings.backup_dir = "   "
        assert state.backup_dir == state.paths.backups

    def test_read_backup_valid_and_invalid_names(self, state):
        p = mk_backup(state, state.backup_dir)
        assert read_backup(state.backup_dir, p.name) == p.read_text(encoding="utf-8")
        for bad in ("../evil.ammbak", "sub/dir.ammbak", "..\\evil.ammbak", "C:\\Windows\\x.ammbak", "notes.txt", "x.ammbak ", "", "missing.ammbak"):
            with pytest.raises(ValidationError):
                read_backup(state.backup_dir, bad)

    def test_make_state_has_no_password_anywhere_in_backup_files(self, state):
        seed(state)
        mk_backup(state, state.backup_dir)
        for file in state.backup_dir.iterdir():
            assert TEST_PASSWORD not in file.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- web routes


@pytest.fixture
def web(make_client, memory_keyring):
    from conftest import make_settings

    with make_client(settings=make_settings(), keyring_backend=memory_keyring) as client:
        yield client


def state_of(client):
    return client.app.state.amm


def backup_files(client) -> list:
    return sorted(state_of(client).backup_dir.glob(f"*{BACKUP_SUFFIX}"))


def test_web_settings_backup_creates_file(web):
    state = state_of(web)
    acc = add_account(state, "web@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    resp = csrf_post(web, "/settings/backup")
    assert resp.status_code == 303
    files = backup_files(web)
    assert len(files) == 1
    assert files[0].parent == state.paths.backups
    assert TEST_PASSWORD not in files[0].read_text(encoding="utf-8")


def test_web_settings_backup_uses_custom_backup_dir(web, tmp_path):
    state = state_of(web)
    custom = tmp_path / "custom-backups"
    state.settings.backup_dir = str(custom)
    resp = csrf_post(web, "/settings/backup")
    assert resp.status_code == 303
    assert len(list(custom.glob(f"*{BACKUP_SUFFIX}"))) == 1


def test_web_settings_restore_upload_restores_deleted_accounts(web):
    state = state_of(web)
    acc = add_account(state, "restoreme@atomicmail.io", display_name="Restore Me", new_group="VIP")
    save_password(state, acc, TEST_PASSWORD)
    csrf_post(web, "/settings/backup")
    backup = backup_files(web)[0]
    content = backup.read_bytes()

    with state.sessions() as db:
        row = db.scalar(select(Account).where(Account.email == "restoreme@atomicmail.io"))
        account_service.delete_account(db, row, state.credentials, state.paths.profiles)
        db.commit()
    assert state.credentials.get_password(acc.credential_ref if acc.credential_ref else "") is None

    resp = csrf_post(
        web,
        "/settings/restore",
        files={"file": (backup.name, content, "application/octet-stream")},
    )
    assert resp.status_code == 303
    assert "level=error" not in resp.headers["location"]
    with state.sessions() as db:
        row = db.scalar(select(Account).where(Account.email == "restoreme@atomicmail.io"))
        assert row is not None and row.display_name == "Restore Me"
        assert row.group is not None and row.group.name == "VIP"
        assert row.credential_ref is not None
        assert state.credentials.get_password(row.credential_ref) == TEST_PASSWORD
    follow = web.get(resp.headers["location"])
    assert TEST_PASSWORD not in follow.text


def test_web_settings_restore_invalid_file_shows_error_and_changes_nothing(web):
    state = state_of(web)
    add_account(state, "keep@atomicmail.io")
    resp = csrf_post(web, "/settings/restore", files={"file": ("junk.ammbak", b"not a backup", "application/octet-stream")})
    if resp.status_code == 303:
        assert "level=error" in resp.headers["location"]
    else:
        assert resp.status_code in (200, 400) and "error" in resp.text.lower()
    with state.sessions() as db:
        assert [a.email for a in db.scalars(select(Account)).all()] == ["keep@atomicmail.io"]


def test_web_settings_restore_without_file_is_rejected(web):
    state = state_of(web)
    assert state is not None
    resp = csrf_post(web, "/settings/restore")
    assert resp.status_code in (303, 200, 400, 422)
    if resp.status_code == 303:
        assert "level=error" in resp.headers["location"]
    with state.sessions() as db:
        assert db.scalars(select(Account)).all() == []


def test_web_settings_backups_delete_removes_file(web):
    csrf_post(web, "/settings/backup")
    csrf_post(web, "/settings/backup")
    files = backup_files(web)
    assert len(files) == 2
    victim = files[0]
    resp = csrf_post(web, "/settings/backups/delete", data={"name": victim.name})
    assert resp.status_code == 303
    assert not victim.exists()
    assert [f.name for f in backup_files(web)] == [files[1].name]


def test_web_settings_backups_delete_rejects_path_traversal(web, tmp_path):
    state = state_of(web)
    assert state is not None
    outsider = tmp_path / "outside.ammbak"
    outsider.write_text("keep me", encoding="utf-8")
    csrf_post(web, "/settings/backup")
    resp = csrf_post(web, "/settings/backups/delete", data={"name": "../outside.ammbak"})
    assert resp.status_code == 303
    assert outsider.exists()
    assert len(backup_files(web)) == 1

    resp = csrf_post(web, "/settings/backups/delete", data={"name": "does-not-exist.ammbak"})
    assert resp.status_code == 303
    assert len(backup_files(web)) == 1


def test_web_backup_routes_require_csrf(web):
    assert web.post("/settings/backup", follow_redirects=False).status_code == 403
    assert web.post("/settings/restore", follow_redirects=False).status_code == 403
    assert web.post("/settings/backups/delete", data={"name": "x.ammbak"}, follow_redirects=False).status_code == 403
    assert backup_files(web) == []
    _ = csrf_get, GroupRepository
