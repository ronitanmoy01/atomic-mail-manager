"""Activity logging: stored fields, ordering, filters, event labels and secret hygiene."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from conftest import TEST_PASSWORD, account_form
from sqlalchemy import select

from app.models import ActivityLog
from app.services import account_service, activity_service
from app.services.activity_service import EVENTS

REQUIRED_EVENTS = (
    "account_added",
    "account_updated",
    "account_deleted",
    "login_initiated",
    "login_completed",
    "login_failed",
    "session_expired",
    "browser_opened",
    "browser_closed",
    "accounts_imported",
    "accounts_exported",
    "credential_saved",
    "credential_deleted",
    "backup_created",
)


class TestEventLabels:
    def test_all_required_event_keys_have_labels(self):
        missing = [key for key in REQUIRED_EVENTS if key not in EVENTS]
        assert missing == [], f"missing event labels: {missing}"
        for key in REQUIRED_EVENTS:
            assert isinstance(EVENTS[key], str) and EVENTS[key].strip(), key

    def test_labels_are_distinct_except_known_aliases(self):
        # Every required label must be non-empty; duplicates only tolerated for none of the required set.
        labels = [EVENTS[key] for key in REQUIRED_EVENTS]
        assert len(set(labels)) == len(labels)


class TestLogStorage:
    def test_log_stores_fields_with_explicit_ids(self, db):
        entry = activity_service.log(
            db, "login_failed", "Boom", account_id=7, email="x@atomicmail.io", level="error"
        )
        db.commit()
        assert entry.id is not None
        assert entry.event == "login_failed"
        assert entry.message == "Boom"
        assert entry.level == "error"
        assert entry.account_id == 7
        assert entry.email == "x@atomicmail.io"
        assert entry.ts is not None

    def test_log_prefers_account_object_over_explicit_ids(self, db):
        acc = account_service.create_account(db, account_form("a@atomicmail.io"))
        db.commit()
        entry = activity_service.log(db, "login_completed", "ok", account=acc, account_id=999, email="ignored@x.io")
        assert entry.account_id == acc.id
        assert entry.email == "a@atomicmail.io"

    def test_log_defaults(self, db):
        entry = activity_service.log(db, "browser_closed")
        assert entry.message == ""
        assert entry.level == "info"
        assert entry.account_id is None and entry.email is None

    def test_log_truncates_long_message(self, db):
        entry = activity_service.log(db, "browser_closed", "x" * 1000)
        assert len(entry.message) == 400


class TestListing:
    def test_newest_first_ordering(self, db):
        acc = account_service.create_account(db, account_form("a@atomicmail.io"))
        db.commit()
        for i in range(5):
            activity_service.log(db, "account_updated", f"m{i}", account=acc)
        db.commit()
        rows, total = activity_service.list_activity(db)
        assert total == 6  # account_added + 5 updates
        assert [r.message for r in rows[:5]] == ["m4", "m3", "m2", "m1", "m0"]

    def test_filter_by_account(self, db):
        a = account_service.create_account(db, account_form("a@atomicmail.io"))
        b = account_service.create_account(db, account_form("b@atomicmail.io"))
        db.commit()
        activity_service.log(db, "account_updated", "only-b", account=b)
        db.commit()
        rows, total = activity_service.list_activity(db, account_id=a.id)
        assert total == 1 and rows[0].event == "account_added" and rows[0].email == "a@atomicmail.io"
        rows, total = activity_service.list_activity(db, account_id=b.id)
        assert total == 2

    def test_filter_by_event(self, db):
        a = account_service.create_account(db, account_form("a@atomicmail.io"))
        db.commit()
        activity_service.log(db, "login_completed", "done", account=a)
        activity_service.log(db, "login_failed", "nope", account=a)
        activity_service.log(db, "login_completed", "done again", account=a)
        db.commit()
        rows, total = activity_service.list_activity(db, event="login_completed")
        assert total == 2
        assert [r.message for r in rows] == ["done again", "done"]

    def test_filter_combines_account_and_event(self, db):
        a = account_service.create_account(db, account_form("a@atomicmail.io"))
        b = account_service.create_account(db, account_form("b@atomicmail.io"))
        db.commit()
        activity_service.log(db, "login_completed", "a-done", account=a)
        activity_service.log(db, "login_completed", "b-done", account=b)
        db.commit()
        rows, total = activity_service.list_activity(db, account_id=a.id, event="login_completed")
        assert total == 1 and rows[0].message == "a-done"

    def test_limit_and_offset_pagination(self, db):
        for i in range(10):
            activity_service.log(db, "browser_opened", f"m{i}")
        db.commit()
        page1, total = activity_service.list_activity(db, limit=3, offset=0)
        page2, _ = activity_service.list_activity(db, limit=3, offset=3)
        assert total == 10
        assert [r.message for r in page1] == ["m9", "m8", "m7"]
        assert [r.message for r in page2] == ["m6", "m5", "m4"]

    def test_ordering_ties_break_by_id_desc(self, db):
        ts = datetime(2026, 3, 1, 9, 0, 0, tzinfo=UTC)
        db.add_all(
            [
                ActivityLog(event="account_added", message="first", ts=ts),
                ActivityLog(event="account_added", message="second", ts=ts),
                ActivityLog(event="account_added", message="earlier", ts=ts - timedelta(seconds=10)),
            ]
        )
        db.commit()
        rows, _ = activity_service.list_activity(db)
        assert [r.message for r in rows] == ["second", "first", "earlier"]


class TestNoSecretsInActivity:
    def test_credential_flows_never_log_the_password(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io", display_name="Alice"))
        db.commit()
        account_service.save_credential(db, acc, TEST_PASSWORD, state.credentials)
        db.commit()
        account_service.update_account(db, acc, account_form("alice@atomicmail.io", display_name="Alice Updated"))
        db.commit()
        account_service.delete_credential(db, acc, state.credentials)
        db.commit()
        account_service.save_credential(db, acc, "another-Secret-999", state.credentials)
        db.commit()
        account_service.delete_account(db, acc, state.credentials, state.paths.profiles)
        db.commit()

        rows = db.scalars(select(ActivityLog)).all()
        assert len(rows) >= 5
        for row in rows:
            assert TEST_PASSWORD not in row.message
            assert "another-Secret-999" not in row.message
            assert TEST_PASSWORD not in row.event

    def test_account_events_for_typical_lifecycle(self, db, state):
        acc = account_service.create_account(db, account_form("alice@atomicmail.io"))
        db.commit()
        account_service.update_account(db, acc, account_form("alice@atomicmail.io", display_name="A"))
        db.commit()
        account_service.save_credential(db, acc, TEST_PASSWORD, state.credentials)
        db.commit()
        account_service.delete_credential(db, acc, state.credentials)
        db.commit()
        account_service.delete_account(db, acc, state.credentials, state.paths.profiles)
        db.commit()
        events = [r.event for r in db.scalars(select(ActivityLog).order_by(ActivityLog.id)).all()]
        assert events == [
            "account_added",
            "account_updated",
            "credential_saved",
            "credential_deleted",
            "account_deleted",
        ]
