"""Account/group CRUD, validation, duplicate detection, profile sequence and bulk operations (service level)."""

from __future__ import annotations

import pytest
from conftest import TEST_PASSWORD, account_form
from sqlalchemy import select

from app.models import Account, ActivityLog, Group
from app.repositories import AccountFilter, AccountRepository, GroupRepository
from app.services import account_service
from app.services.errors import DuplicateAccountError, NotFoundError, ValidationError


def fetch(db, account_id: int) -> Account | None:
    db.expire_all()
    return db.get(Account, account_id)


def events_for(db, account_id: int) -> list[str]:
    rows = db.scalars(select(ActivityLog).where(ActivityLog.account_id == account_id).order_by(ActivityLog.id))
    return [r.event for r in rows]


def group_id(db, name: str) -> int:
    group = GroupRepository(db).by_name(name)
    assert group is not None, f"group {name!r} missing"
    return group.id


# --------------------------------------------------------------------------- create


class TestCreateAccount:
    def test_create_valid_account(self, db, state):
        acc = account_service.create_account(
            db,
            account_form("Alice@AtomicMail.io", display_name="Alice", description="d", notes="n", favorite=True),
        )
        db.commit()
        assert acc.id is not None
        assert acc.email == "alice@atomicmail.io"  # normalized
        assert acc.display_name == "Alice"
        assert acc.description == "d"
        assert acc.notes == "n"
        assert acc.favorite is True
        assert acc.enabled is True
        assert acc.status == "saved"
        assert acc.profile_seq == 1
        assert acc.profile_id == "account_001"
        assert acc.credential_ref is None
        assert acc.created_at is not None
        assert "account_added" in events_for(db, acc.id)

    @pytest.mark.parametrize(
        "email",
        [
            "",
            "   ",
            "alice",
            "alice@gmail.com",
            "alice@atomicmail.io.evil.com",
            "alice@sub.atomicmail.io",
            "@atomicmail.io",
            "alice@",
            "al ice@atomicmail.io",
            "alice<script>@atomicmail.io",
            ".alice@atomicmail.io",
            "alice.@atomicmail.io",
            "alice..bob@atomicmail.io",
            "alice@atomicmail.io ",
        ],
    )
    def test_invalid_or_malformed_emails_rejected(self, db, email):
        with pytest.raises(ValidationError):
            account_service.create_account(db, account_form(email))
        assert db.scalars(select(Account)).all() == []

    @pytest.mark.parametrize(
        "email",
        ["a@atomicmail.io", "user.name+tag@atomicmail.io", "x_y-z'1@atomicmail.io"],
    )
    def test_valid_local_parts_accepted(self, db, email):
        acc = account_service.create_account(db, account_form(email))
        db.commit()
        assert acc.email == email

    def test_too_long_display_name_rejected(self, db):
        with pytest.raises(ValidationError, match="Display name"):
            account_service.create_account(db, account_form("alice@atomicmail.io", display_name="x" * 121))
        account_service.create_account(db, account_form("bob@atomicmail.io", display_name="x" * 120))

    def test_description_and_notes_limits(self, db):
        with pytest.raises(ValidationError):
            account_service.create_account(db, account_form("a@atomicmail.io", description="x" * 2001))
        with pytest.raises(ValidationError):
            account_service.create_account(db, account_form("b@atomicmail.io", notes="x" * 4001))

    def test_group_assignment_by_id_and_new_group_name(self, db, state):
        work = account_service.ensure_group(db, "Work")
        acc = account_service.create_account(db, account_form("a@atomicmail.io", group_id=work.id))
        assert acc.group_id == work.id
        acc2 = account_service.create_account(db, account_form("b@atomicmail.io", new_group="  Clients   VIP "))
        db.commit()
        clients = GroupRepository(db).by_name("Clients VIP")
        assert clients is not None and acc2.group_id == clients.id

    def test_unknown_group_id_rejected(self, db):
        with pytest.raises(ValidationError):
            account_service.create_account(db, account_form("a@atomicmail.io", group_id="999"))
        with pytest.raises(ValidationError):
            account_service.create_account(db, account_form("a@atomicmail.io", group_id="not-a-number"))

    def test_default_group_applied_only_when_form_has_no_group(self, db):
        acc = account_service.create_account(db, account_form("a@atomicmail.io"), default_group="Personal")
        db.commit()
        assert acc.group_id == group_id(db, "Personal")
        acc2 = account_service.create_account(db, account_form("b@atomicmail.io"), default_group="Personal")
        other = account_service.ensure_group(db, "Other")
        acc3 = account_service.create_account(db, account_form("c@atomicmail.io", group_id=other.id), default_group="Personal")
        assert acc3.group_id == other.id
        assert acc2.group_id != other.id


class TestDuplicateDetection:
    def test_duplicate_different_case_rejected(self, db):
        account_service.create_account(db, account_form("alice@atomicmail.io"))
        with pytest.raises(DuplicateAccountError):
            account_service.create_account(db, account_form("ALICE@atomicmail.io"))
        assert db.scalars(select(Account)).all().__len__() == 1

    def test_duplicate_with_surrounding_whitespace_rejected(self, db):
        account_service.create_account(db, account_form("alice@atomicmail.io"))
        with pytest.raises(DuplicateAccountError):
            account_service.create_account(db, account_form("  alice@atomicmail.io  "))

    def test_duplicate_after_failed_first_attempt_is_not_falsely_flagged(self, db):
        with pytest.raises(ValidationError):
            account_service.create_account(db, account_form("alice@gmail.com"))
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        assert acc.email == "alice@atomicmail.io"


class TestProfileSequence:
    def test_profile_seq_increments_and_is_never_reused_after_delete(self, db, state):
        a = account_service.create_account(db, account_form("a@atomicmail.io"))
        b = account_service.create_account(db, account_form("b@atomicmail.io"))
        c = account_service.create_account(db, account_form("c@atomicmail.io"))
        db.commit()
        assert [a.profile_id, b.profile_id, c.profile_id] == ["account_001", "account_002", "account_003"]
        assert [a.profile_seq, b.profile_seq, c.profile_seq] == [1, 2, 3]

        # Directory for c exists on disk before deletion.
        (state.paths.profiles / c.profile_id).mkdir(parents=True, exist_ok=True)
        account_service.delete_account(db, c, state.credentials, state.paths.profiles)
        d = account_service.create_account(db, account_form("d@atomicmail.io"))
        db.commit()
        assert d.profile_seq == 4
        assert d.profile_id == "account_004"
        assert d.email == "d@atomicmail.io"

    def test_deleting_everything_then_creating_does_not_restart_at_001(self, db, state):
        first = account_service.create_account(db, account_form("a@atomicmail.io"))
        db.commit()
        account_service.delete_account(db, first, state.credentials, state.paths.profiles)
        db.commit()
        nxt = account_service.create_account(db, account_form("b@atomicmail.io"))
        assert nxt.profile_seq == 2
        assert nxt.profile_id == "account_002"


# --------------------------------------------------------------------------- update


class TestUpdateAccount:
    def test_update_fields(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io", display_name="Alice"))
        db.commit()
        old_updated = acc.updated_at
        work = account_service.ensure_group(db, "Work")
        account_service.update_account(
            db,
            acc,
            account_form(
                "alice+new@atomicmail.io",
                display_name="Alice B",
                description="new desc",
                notes="new notes",
                group_id=work.id,
                favorite=True,
                enabled=False,
            ),
        )
        db.commit()
        reloaded = fetch(db, acc.id)
        assert reloaded.email == "alice+new@atomicmail.io"
        assert reloaded.display_name == "Alice B"
        assert reloaded.description == "new desc"
        assert reloaded.notes == "new notes"
        assert reloaded.group_id == work.id
        assert reloaded.favorite is True
        assert reloaded.enabled is False
        assert reloaded.profile_seq == 1  # identity is stable
        assert reloaded.updated_at >= old_updated
        events = events_for(db, acc.id)
        assert "account_updated" in events
        assert "account_disabled" in events
        assert "account_enabled" not in events

    def test_update_enable_logs_account_enabled(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io", enabled=False))
        db.commit()
        account_service.update_account(db, acc, account_form("alice@atomicmail.io", enabled=True))
        db.commit()
        assert fetch(db, acc.id).enabled is True
        assert "account_enabled" in events_for(db, acc.id)

    def test_update_without_enabled_change_does_not_log_toggle(self, db):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_service.update_account(db, acc, account_form("alice@atomicmail.io", display_name="X"))
        db.commit()
        events = events_for(db, acc.id)
        assert "account_enabled" not in events and "account_disabled" not in events

    def test_duplicate_rename_rejected_and_original_untouched(self, db):
        account_service.create_account(db, account_form("alice@atomicmail.io", display_name="Alice"))
        b = account_service.create_account(db, account_form("bob@atomicmail.io", display_name="Bob"))
        db.commit()
        with pytest.raises(DuplicateAccountError):
            account_service.update_account(db, b, account_form("ALICE@atomicmail.io", display_name="Changed"))
        db.rollback()
        bob = fetch(db, b.id)
        assert bob.email == "bob@atomicmail.io"
        assert bob.display_name == "Bob"

    def test_rename_to_own_email_with_different_case_allowed(self, db):
        a = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_service.update_account(db, a, account_form("ALICE@atomicmail.io", display_name="Alice"))
        db.commit()
        assert fetch(db, a.id).email == "alice@atomicmail.io"

    def test_group_change_to_new_group_and_to_none(self, db):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_service.update_account(db, acc, account_form("alice@atomicmail.io", new_group="VIP"))
        db.commit()
        vip = GroupRepository(db).by_name("VIP")
        assert vip is not None
        assert fetch(db, acc.id).group_id == vip.id
        account_service.update_account(db, acc, account_form("alice@atomicmail.io", group_id=""))
        db.commit()
        assert fetch(db, acc.id).group_id is None

    def test_invalid_update_rejected(self, db):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io", display_name="Keep"))
        db.commit()
        with pytest.raises(ValidationError):
            account_service.update_account(db, acc, account_form("not-an-email", display_name="Bad"))
        db.rollback()
        assert fetch(db, acc.id).email == "alice@atomicmail.io"
        assert fetch(db, acc.id).display_name == "Keep"

    def test_get_account_missing_raises_not_found(self, db):
        with pytest.raises(NotFoundError):
            account_service.get_account(db, 4242)


# --------------------------------------------------------------------------- delete


class TestDeleteAccount:
    def test_delete_removes_row_credential_and_profile_dir(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_service.save_credential(db, acc, TEST_PASSWORD, state.credentials)
        db.commit()
        ref = acc.credential_ref
        assert ref and state.credentials.get_password(ref) == TEST_PASSWORD
        profile = state.paths.profiles / acc.profile_id
        profile.mkdir(parents=True, exist_ok=True)
        (profile / "Cookies").write_text("x", encoding="utf-8")

        account_id = acc.id
        account_service.delete_account(db, acc, state.credentials, state.paths.profiles)
        db.commit()

        assert fetch(db, account_id) is None
        assert state.credentials.get_password(ref) is None
        assert not profile.exists()
        events = events_for(db, account_id)
        assert "account_deleted" in events
        assert "credential_deleted" in events

    def test_delete_without_credential_or_profile_still_works(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_id = acc.id
        account_service.delete_account(db, acc, state.credentials, state.paths.profiles)
        db.commit()
        assert fetch(db, account_id) is None
        events = events_for(db, account_id)
        assert "account_deleted" in events and "credential_deleted" not in events

    def test_delete_does_not_touch_other_accounts(self, db, state):
        a = account_service.create_account(db, account_form("a@atomicmail.io"))
        b = account_service.create_account(db, account_form("b@atomicmail.io"))
        db.commit()
        account_service.delete_account(db, a, state.credentials, state.paths.profiles)
        db.commit()
        assert fetch(db, b.id) is not None
        assert [x.email for x in db.scalars(select(Account)).all()] == ["b@atomicmail.io"]


class TestFavoriteAndCredential:
    def test_favorite_toggle(self, db):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        assert acc.favorite is False
        account_service.bulk_set_favorite([acc], True)
        db.commit()
        assert fetch(db, acc.id).favorite is True
        account_service.bulk_set_favorite([acc], False)
        db.commit()
        assert fetch(db, acc.id).favorite is False

    def test_save_credential_uses_opaque_ref_and_never_logs_password(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_service.save_credential(db, acc, TEST_PASSWORD, state.credentials)
        db.commit()
        reloaded = fetch(db, acc.id)
        assert reloaded.credential_ref and reloaded.credential_ref != TEST_PASSWORD
        assert TEST_PASSWORD not in reloaded.credential_ref
        assert all(c.isalnum() or c in "-_" for c in reloaded.credential_ref)
        assert state.credentials.get_password(reloaded.credential_ref) == TEST_PASSWORD

        # Saving again reuses the same ref.
        account_service.save_credential(db, acc, "other-pass", state.credentials)
        db.commit()
        assert fetch(db, acc.id).credential_ref == reloaded.credential_ref
        assert state.credentials.get_password(reloaded.credential_ref) == "other-pass"

        for row in db.scalars(select(ActivityLog)).all():
            assert TEST_PASSWORD not in row.message
            assert "other-pass" not in row.message

    def test_save_empty_credential_rejected(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        with pytest.raises(ValidationError):
            account_service.save_credential(db, acc, "", state.credentials)
        assert fetch(db, acc.id).credential_ref is None

    def test_delete_credential_clears_ref_and_backend(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_service.save_credential(db, acc, TEST_PASSWORD, state.credentials)
        db.commit()
        ref = acc.credential_ref
        account_service.delete_credential(db, acc, state.credentials)
        db.commit()
        assert fetch(db, acc.id).credential_ref is None
        assert state.credentials.get_password(ref) is None
        assert "credential_deleted" in events_for(db, acc.id)

    def test_delete_credential_when_none_is_noop(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_service.delete_credential(db, acc, state.credentials)
        db.commit()
        assert fetch(db, acc.id).credential_ref is None
        assert "credential_deleted" not in events_for(db, acc.id)


# --------------------------------------------------------------------------- bulk


class TestBulkOperations:
    def _three(self, db):
        accounts = [
            account_service.create_account(db, account_form(f"u{i}@atomicmail.io", group_id=""))
            for i in range(3)
        ]
        db.commit()
        return accounts

    def test_bulk_enable_disable_logs_only_changes(self, db):
        accounts = self._three(db)
        accounts[0].enabled = False
        db.commit()
        account_service.bulk_set_enabled(db, accounts, False)
        db.commit()
        assert [fetch(db, a.id).enabled for a in accounts] == [False, False, False]
        # Only the two that actually changed got an event.
        disabled_events = db.scalars(select(ActivityLog).where(ActivityLog.event == "account_disabled")).all()
        assert len(disabled_events) == 2
        account_service.bulk_set_enabled(db, accounts, False)  # no-op
        db.commit()
        assert len(db.scalars(select(ActivityLog).where(ActivityLog.event == "account_disabled")).all()) == 2

        account_service.bulk_set_enabled(db, accounts, True)
        db.commit()
        assert all(fetch(db, a.id).enabled for a in accounts)
        assert len(db.scalars(select(ActivityLog).where(ActivityLog.event == "account_enabled")).all()) == 3

    def test_bulk_favorite_outlined(self, db):
        accounts = self._three(db)
        account_service.bulk_set_favorite(accounts, True)
        db.commit()
        assert all(fetch(db, a.id).favorite for a in accounts)

    def test_bulk_group_and_ungroup(self, db):
        accounts = self._three(db)
        team = account_service.ensure_group(db, "Team")
        account_service.set_group(db, accounts, team)
        db.commit()
        assert all(fetch(db, a.id).group_id == team.id for a in accounts)
        account_service.set_group(db, accounts, None)
        db.commit()
        assert all(fetch(db, a.id).group_id is None for a in accounts)

    def test_bulk_delete_credential_and_profile_per_account(self, db, state):
        accounts = self._three(db)
        account_service.save_credential(db, accounts[0], TEST_PASSWORD, state.credentials)
        db.commit()
        ref = accounts[0].credential_ref
        for a in accounts:
            (state.paths.profiles / a.profile_id).mkdir(parents=True, exist_ok=True)
        for a in accounts:
            account_service.delete_account(db, a, state.credentials, state.paths.profiles)
        db.commit()
        assert db.scalars(select(Account)).all() == []
        assert state.credentials.get_password(ref) is None
        for a in accounts:
            assert not (state.paths.profiles / a.profile_id).exists()


# --------------------------------------------------------------------------- groups


class TestGroups:
    def test_clean_group_name(self):
        assert account_service.clean_group_name("  Work   Team  ") == "Work Team"
        assert account_service.clean_group_name("VIP") == "VIP"
        assert account_service.clean_group_name("a" * 80) == "a" * 80
        for bad in ("", "   ", "\t\n", "a" * 81, "bad\x00name", "bad\x07name"):
            with pytest.raises(ValidationError):
                account_service.clean_group_name(bad)

    def test_ensure_default_groups_seeds_only_when_empty(self, db):
        account_service.ensure_default_groups(db, ("Personal", "Work"))
        db.commit()
        assert sorted(g.name for g in db.scalars(select(Group)).all()) == ["Personal", "Work"]
        account_service.ensure_default_groups(db, ("Personal", "Work", "Extra"))
        assert sorted(g.name for g in db.scalars(select(Group)).all()) == ["Personal", "Work"]

    def test_default_groups_in_state_are_the_five_expected(self, state):
        with state.sessions() as db:
            names = sorted(g.name for g in db.scalars(select(Group)).all())
        assert names == ["Important", "Other", "Personal", "Testing", "Work"]

    def test_ensure_group_case_insensitive_reuse(self, db):
        first = account_service.ensure_group(db, "Clients")
        db.commit()
        again = account_service.ensure_group(db, "  clients ")
        assert again is not None and again.id == first.id
        assert len(db.scalars(select(Group)).all()) == 1

    def test_ensure_group_create_false_does_not_insert(self, db):
        assert account_service.ensure_group(db, "Ghost", create=False) is None
        assert db.scalars(select(Group)).all() == []

    def test_ensure_group_validates_name(self, db):
        with pytest.raises(ValidationError):
            account_service.ensure_group(db, "   ")

    def test_group_rename_and_delete_keeps_accounts_with_null_group(self, db):
        group = account_service.ensure_group(db, "Clients", "#ff0000")
        acc = account_service.create_account(db, account_form("a@atomicmail.io", group_id=group.id))
        db.commit()

        group.name = "Clients 2026"
        db.commit()
        assert fetch(db, acc.id).group_id == group.id
        assert GroupRepository(db).by_name("clients 2026").id == group.id

        GroupRepository(db).delete(group)
        db.commit()
        assert GroupRepository(db).by_name("Clients 2026") is None
        kept = fetch(db, acc.id)
        assert kept is not None and kept.group_id is None

    def test_group_repo_list_with_counts(self, db, state):
        group = account_service.ensure_group(db, "Work")
        account_service.create_account(db, account_form("a@atomicmail.io", group_id=group.id))
        account_service.create_account(db, account_form("b@atomicmail.io", group_id=group.id))
        db.commit()
        counts = {g.name: n for g, n in GroupRepository(db).list_with_counts()}
        assert counts["Work"] == 2
        assert "Personal" not in counts  # the bare `db` fixture has no seeded default groups

    def test_account_service_list_accounts_wrapper(self, db):
        account_service.create_account(db, account_form("a@atomicmail.io"))
        db.commit()
        rows, total = account_service.list_accounts(db, AccountFilter(q="a@atomicmail"))
        assert total == 1 and rows[0].email == "a@atomicmail.io"

    def test_repo_next_profile_seq_uses_max(self, db):
        repo = AccountRepository(db)
        assert repo.next_profile_seq() == 1
        db.add(Account(email="x@atomicmail.io", profile_seq=7, profile_id="account_007"))
        db.flush()
        assert repo.next_profile_seq() == 8
