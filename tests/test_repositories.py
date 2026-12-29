"""AccountRepository filtering, sorting, pagination, counts and large-dataset behaviour."""

from __future__ import annotations

import time
from datetime import datetime, timedelta

import pytest
from conftest import bulk_insert_accounts

from app.models import Account, ActivityLog, Group
from app.repositories import AccountFilter, AccountRepository, ActivityRepository, GroupRepository


def add(
    db,
    email: str,
    *,
    seq: int,
    display_name: str = "",
    notes: str = "",
    description: str = "",
    status: str = "saved",
    enabled: bool = True,
    favorite: bool = False,
    group_id: int | None = None,
    created_at: datetime | None = None,
    last_login_at: datetime | None = None,
    last_activity_at: datetime | None = None,
) -> Account:
    row = Account(
        email=email,
        display_name=display_name,
        notes=notes,
        description=description,
        status=status,
        enabled=enabled,
        favorite=favorite,
        group_id=group_id,
        profile_seq=seq,
        profile_id=f"account_{seq:03d}",
        created_at=created_at,
        last_login_at=last_login_at,
        last_activity_at=last_activity_at,
    )
    db.add(row)
    db.flush()
    return row


def emails(rows: list[Account]) -> list[str]:
    return [r.email for r in rows]


@pytest.fixture
def repo(db):
    return AccountRepository(db)


class TestSearch:
    def test_q_matches_email_name_notes_description_case_insensitive_partial(self, db, repo):
        add(db, "alice@atomicmail.io", seq=1, display_name="Alice Wonderland")
        add(db, "bob@atomicmail.io", seq=2, notes="Works on Project Phoenix")
        add(db, "carol@atomicmail.io", seq=3, description="Backup for the alpha team")
        add(db, "dave@atomicmail.io", seq=4)
        db.commit()

        assert emails(repo.list(AccountFilter(q="ALICE"))[0]) == ["alice@atomicmail.io"]
        assert emails(repo.list(AccountFilter(q="wonder"))[0]) == ["alice@atomicmail.io"]
        assert emails(repo.list(AccountFilter(q="phoenix"))[0]) == ["bob@atomicmail.io"]
        assert emails(repo.list(AccountFilter(q="ALPHA"))[0]) == ["carol@atomicmail.io"]
        assert set(emails(repo.list(AccountFilter(q="@atomicmail.io"))[0])) == {
            "alice@atomicmail.io",
            "bob@atomicmail.io",
            "carol@atomicmail.io",
            "dave@atomicmail.io",
        }
        assert emails(repo.list(AccountFilter(q="nomatch-xyz"))[0]) == []

    def test_q_total_reflects_filter(self, db, repo):
        add(db, "alice@atomicmail.io", seq=1)
        add(db, "bob@atomicmail.io", seq=2)
        db.commit()
        rows, total = repo.list(AccountFilter(q="alice"))
        assert total == 1 and len(rows) == 1


class TestStatusFilters:
    @pytest.fixture
    def population(self, db):
        add(db, "logged@atomicmail.io", seq=1, status="logged_in")
        add(db, "fresh@atomicmail.io", seq=2, status="not_logged_in")
        add(db, "expired@atomicmail.io", seq=3, status="session_expired")
        add(db, "auth@atomicmail.io", seq=4, status="auth_required")
        add(db, "saved@atomicmail.io", seq=5, status="saved")
        add(db, "err@atomicmail.io", seq=6, status="error")
        add(db, "off@atomicmail.io", seq=7, status="saved", enabled=False)
        add(db, "offlogged@atomicmail.io", seq=8, status="logged_in", enabled=False)
        add(db, "fav@atomicmail.io", seq=9, status="logged_in", favorite=True)
        add(db, "favoff@atomicmail.io", seq=10, status="saved", favorite=True, enabled=False)
        db.commit()

    def test_disabled_bucket(self, db, repo, population):
        rows, total = repo.list(AccountFilter(status="disabled"))
        assert total == 3
        assert set(emails(rows)) == {"off@atomicmail.io", "offlogged@atomicmail.io", "favoff@atomicmail.io"}

    def test_favorite_bucket_only_enabled_favorites(self, db, repo, population):
        rows, total = repo.list(AccountFilter(status="favorite"))
        assert emails(rows) == ["fav@atomicmail.io"]
        assert total == 1

    def test_login_required_bucket(self, db, repo, population):
        rows, total = repo.list(AccountFilter(status="login_required"))
        assert set(emails(rows)) == {
            "fresh@atomicmail.io",
            "expired@atomicmail.io",
            "auth@atomicmail.io",
            "err@atomicmail.io",
        }
        assert total == 4

    @pytest.mark.parametrize(
        ("bucket", "expected"),
        [
            ("saved", ["saved@atomicmail.io"]),
            ("not_logged_in", ["fresh@atomicmail.io"]),
            ("logged_in", ["logged@atomicmail.io", "fav@atomicmail.io"]),
            ("session_expired", ["expired@atomicmail.io"]),
            ("auth_required", ["auth@atomicmail.io"]),
            ("error", ["err@atomicmail.io"]),
        ],
    )
    def test_each_bucket_excludes_disabled_and_other_statuses(self, db, repo, population, bucket, expected):
        rows, total = repo.list(AccountFilter(status=bucket))
        assert set(emails(rows)) == set(expected)
        assert total == len(expected)
        assert all(r.enabled for r in rows)

    def test_unknown_status_returns_everything(self, db, repo, population):
        _rows, total = repo.list(AccountFilter(status="bogus"))
        assert total == 10


class TestGroupFilterAndCombination:
    def test_group_filter(self, db, repo):
        work = Group(name="Work")
        home = Group(name="Home")
        db.add_all([work, home])
        db.flush()
        add(db, "a@atomicmail.io", seq=1, group_id=work.id)
        add(db, "b@atomicmail.io", seq=2, group_id=work.id)
        add(db, "c@atomicmail.io", seq=3, group_id=home.id)
        add(db, "d@atomicmail.io", seq=4)
        db.commit()
        rows, total = repo.list(AccountFilter(group_id=work.id))
        assert total == 2 and set(emails(rows)) == {"a@atomicmail.io", "b@atomicmail.io"}
        rows, total = repo.list(AccountFilter(group_id=home.id, status="disabled"))
        assert total == 0 and rows == []

    def test_filters_combine_with_search(self, db, repo):
        add(db, "alice@atomicmail.io", seq=1, status="logged_in")
        add(db, "alice2@atomicmail.io", seq=2, status="saved")
        add(db, "bob@atomicmail.io", seq=3, status="logged_in")
        db.commit()
        rows, total = repo.list(AccountFilter(q="alice", status="logged_in"))
        assert total == 1 and emails(rows) == ["alice@atomicmail.io"]

    def test_rows_carry_loaded_group(self, db, repo):
        work = Group(name="Work")
        db.add(work)
        db.flush()
        add(db, "a@atomicmail.io", seq=1, group_id=work.id)
        db.commit()
        db.expunge_all()
        rows, _ = repo.list(AccountFilter())
        assert rows[0].group is not None and rows[0].group.name == "Work"

    def test_all_for_export_ordered_by_id_and_optional_ids(self, db, repo):
        for i in range(1, 5):
            add(db, f"u{i}@atomicmail.io", seq=i)
        db.commit()
        assert emails(repo.all_for_export()) == [f"u{i}@atomicmail.io" for i in range(1, 5)]
        ids = [r.id for r in repo.all_for_export()][1:3]
        assert emails(repo.all_for_export(ids=ids)) == ["u2@atomicmail.io", "u3@atomicmail.io"]


class TestSorting:
    @pytest.fixture
    def population(self, db):
        base = datetime(2026, 1, 1, 12, 0, 0)
        add(
            db, "Charlie@atomicmail.io", seq=1, display_name="charlie", created_at=base,
            last_login_at=base + timedelta(days=2), last_activity_at=base + timedelta(days=1),
        )
        add(
            db, "alice@atomicmail.io", seq=2, display_name="Zed", created_at=base + timedelta(days=2),
            last_login_at=None, last_activity_at=base + timedelta(days=3),
        )
        add(
            db, "bob@atomicmail.io", seq=3, display_name="alpha", created_at=base + timedelta(days=1),
            last_login_at=base + timedelta(days=1), last_activity_at=None,
        )
        db.commit()

    def test_email_asc_is_case_insensitive(self, db, repo, population):
        rows, _ = repo.list(AccountFilter(sort="email_asc"))
        assert emails(rows) == ["alice@atomicmail.io", "bob@atomicmail.io", "Charlie@atomicmail.io"]

    def test_email_desc(self, db, repo, population):
        rows, _ = repo.list(AccountFilter(sort="email_desc"))
        assert emails(rows) == ["Charlie@atomicmail.io", "bob@atomicmail.io", "alice@atomicmail.io"]

    def test_name_asc_is_case_insensitive_and_breaks_ties_by_email(self, db, repo, population):
        rows, _ = repo.list(AccountFilter(sort="name_asc"))
        assert emails(rows) == ["bob@atomicmail.io", "Charlie@atomicmail.io", "alice@atomicmail.io"]

    def test_created_asc_and_desc(self, db, repo, population):
        assert emails(repo.list(AccountFilter(sort="created_asc"))[0]) == [
            "Charlie@atomicmail.io", "bob@atomicmail.io", "alice@atomicmail.io",
        ]
        assert emails(repo.list(AccountFilter(sort="created_desc"))[0]) == [
            "alice@atomicmail.io", "bob@atomicmail.io", "Charlie@atomicmail.io",
        ]

    def test_last_login_desc_nulls_last(self, db, repo, population):
        rows, _ = repo.list(AccountFilter(sort="last_login"))
        assert emails(rows) == ["Charlie@atomicmail.io", "bob@atomicmail.io", "alice@atomicmail.io"]

    def test_recent_and_activity_sort_nulls_last(self, db, repo, population):
        for sort in ("recent", "activity", "unknown-sort"):
            rows, _ = repo.list(AccountFilter(sort=sort))
            assert emails(rows) == ["alice@atomicmail.io", "Charlie@atomicmail.io", "bob@atomicmail.io"], sort

    def test_sort_applies_to_all_pages(self, db, repo):
        for i in range(1, 8):
            add(db, f"user{i}@atomicmail.io", seq=i)
        db.commit()
        page1 = emails(repo.list(AccountFilter(sort="email_asc", per_page=3, page=1))[0])
        page3 = emails(repo.list(AccountFilter(sort="email_asc", per_page=3, page=3))[0])
        assert page1 == ["user1@atomicmail.io", "user2@atomicmail.io", "user3@atomicmail.io"]
        assert page3 == ["user7@atomicmail.io"]


class TestPagination:
    def test_pages_and_total(self, db, repo):
        for i in range(1, 11):
            add(db, f"user{i:02d}@atomicmail.io", seq=i)
        db.commit()
        p1, total = repo.list(AccountFilter(sort="email_asc", per_page=4, page=1))
        p2, _ = repo.list(AccountFilter(sort="email_asc", per_page=4, page=2))
        p3, _ = repo.list(AccountFilter(sort="email_asc", per_page=4, page=3))
        assert total == 10
        assert emails(p1) == [f"user{i:02d}@atomicmail.io" for i in range(1, 5)]
        assert emails(p2) == [f"user{i:02d}@atomicmail.io" for i in range(5, 9)]
        assert emails(p3) == ["user09@atomicmail.io", "user10@atomicmail.io"]

    def test_page_beyond_end_returns_empty_but_correct_total(self, db, repo):
        for i in range(1, 6):
            add(db, f"user{i}@atomicmail.io", seq=i)
        db.commit()
        rows, total = repo.list(AccountFilter(per_page=3, page=99))
        assert rows == []
        assert total == 5

    def test_zero_or_negative_page_is_clamped_to_first(self, db, repo):
        for i in range(1, 4):
            add(db, f"u{i}@atomicmail.io", seq=i)
        db.commit()
        rows, _ = repo.list(AccountFilter(sort="email_asc", per_page=2, page=0))
        assert emails(rows) == ["u1@atomicmail.io", "u2@atomicmail.io"]
        rows, _ = repo.list(AccountFilter(sort="email_asc", per_page=2, page=-5))
        assert emails(rows) == ["u1@atomicmail.io", "u2@atomicmail.io"]


class TestCounts:
    def test_counts_exact_values(self, db, repo):
        add(db, "saved@atomicmail.io", seq=1, status="saved")
        add(db, "saved2@atomicmail.io", seq=2, status="saved")
        add(db, "fresh@atomicmail.io", seq=3, status="not_logged_in")
        add(db, "logged@atomicmail.io", seq=4, status="logged_in", favorite=True)
        add(db, "expired@atomicmail.io", seq=5, status="session_expired")
        add(db, "auth@atomicmail.io", seq=6, status="auth_required")
        add(db, "err@atomicmail.io", seq=7, status="error", favorite=True)
        add(db, "disabled@atomicmail.io", seq=8, status="saved", enabled=False)
        add(db, "disabled2@atomicmail.io", seq=9, status="logged_in", enabled=False, favorite=True)
        saved_row = add(db, "withcred@atomicmail.io", seq=10, status="saved")
        saved_row.credential_ref = "abc123"
        db.flush()

        c = repo.counts()
        assert c["total"] == 10
        assert c["disabled"] == 2
        assert c["logged_in"] == 1
        assert c["expired"] == 1
        assert c["error"] == 1
        assert c["saved"] == 4  # saved(3) + not_logged_in shown in the "saved" bucket
        assert c["login_required"] == 4  # not_logged_in + expired + auth_required + error
        assert c["favorite"] == 3  # includes the disabled favourite
        assert c["with_credentials"] == 1

    def test_login_required_count_matches_login_required_filter(self, db, repo):
        add(db, "saved@atomicmail.io", seq=1, status="saved")
        add(db, "fresh@atomicmail.io", seq=2, status="not_logged_in")
        add(db, "logged@atomicmail.io", seq=3, status="logged_in")
        add(db, "expired@atomicmail.io", seq=4, status="session_expired")
        add(db, "auth@atomicmail.io", seq=5, status="auth_required")
        add(db, "err@atomicmail.io", seq=6, status="error")
        add(db, "disabled@atomicmail.io", seq=7, status="not_logged_in", enabled=False)
        db.commit()
        _, filter_total = repo.list(AccountFilter(status="login_required"))
        assert repo.counts()["login_required"] == filter_total == 4

    def test_counts_empty_database(self, repo):
        c = repo.counts()
        assert c["total"] == 0
        assert all(v == 0 for v in c.values())


class TestLargeDataset:
    def test_520_accounts_list_counts_and_filters_in_one_transaction(self, make_state):
        state = make_state(name="big")
        bulk_insert_accounts(state, 520)

        with state.sessions() as db:
            repo = AccountRepository(db)
            started = time.perf_counter()
            rows, total = repo.list(AccountFilter(page=1, per_page=24, sort="email_asc"))
            elapsed_list = time.perf_counter() - started
            counts = repo.counts()
            filtered_rows, filtered_total = repo.list(AccountFilter(q="user04", per_page=200))
            page_last, total_last = repo.list(AccountFilter(page=22, per_page=24, sort="email_asc"))

        assert total == 520
        assert len(rows) == 24
        assert counts["total"] == 520
        assert len(filtered_rows) == filtered_total == 100  # user0400..user0499
        assert total_last == 520 and len(page_last) == 16  # 22 * 24 = 528 -> last page has 16
        # Sanity bound only: a single indexed page/list query should be far below this even on slow CI.
        assert elapsed_list < 2.0, f"list() took {elapsed_list:.3f}s for 520 accounts"

    def test_bulk_insert_fixture_rows_are_visible_and_searchable(self, state):
        bulk_insert_accounts(state, 30, prefix="bulk")
        with state.sessions() as db:
            repo = AccountRepository(db)
            rows, total = repo.list(AccountFilter(q="bulk0010"))
            assert total == 1 and rows[0].email == "bulk0010@atomicmail.io"
            assert rows[0].profile_seq == 10 and rows[0].profile_id == "account_010"


class TestActivityRepository:
    def test_activity_repo_orders_newest_first_and_filters(self, db):
        repo = ActivityRepository(db)
        t0 = datetime(2026, 2, 1, 10, 0, 0)
        db.add_all(
            [
                ActivityLog(ts=t0, event="account_added", message="first", account_id=1),
                ActivityLog(ts=t0 + timedelta(seconds=1), event="login_completed", message="second", account_id=1),
                ActivityLog(ts=t0 + timedelta(seconds=2), event="account_added", message="third", account_id=2),
            ]
        )
        db.commit()
        rows, total = repo.list()
        assert total == 3
        assert [r.message for r in rows] == ["third", "second", "first"]
        by_account, total_acc = repo.list(account_id=1)
        assert total_acc == 2 and [r.message for r in by_account] == ["second", "first"]
        by_event, total_ev = repo.list(event="account_added")
        assert total_ev == 2 and [r.message for r in by_event] == ["third", "first"]
        limited, total_limited = repo.list(limit=1, offset=1)
        assert total_limited == 3 and [r.message for r in limited] == ["second"]


class TestGroupRepositoryExtras:
    def test_by_name_case_insensitive_and_trimmed(self, db):
        repo = GroupRepository(db)
        g = repo.add(Group(name="Work"))
        db.commit()
        assert repo.by_name("  WORK ") == g
        assert repo.by_name("missing") is None

    def test_list_with_counts_sorted_case_insensitively(self, db):
        repo = GroupRepository(db)
        repo.add(Group(name="beta"))
        repo.add(Group(name="Alpha"))
        db.commit()
        assert [g.name for g, _ in repo.list_with_counts()] == ["Alpha", "beta"]
