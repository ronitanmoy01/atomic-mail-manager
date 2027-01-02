# Atomic Mail Manager (AMM) 📬

A local, single-user web dashboard for managing 50+ `@atomicmail.io` accounts: account metadata, groups, secure credential storage, an isolated Playwright browser context per active account backed by a small encrypted session-state file (one shared Chromium process, no full Chromium profile per account), automatic sign-in on every open, import/export, encrypted backups and an activity log.

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.12%2B-blue.svg" alt="Python Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License"></a>
  <a href="https://badge.fury.io/py/atomic-mail-manager"><img src="https://badge.fury.io/py/atomic-mail-manager.svg?nocache=1" alt="PyPI version"></a>
  <a href="https://pepy.tech/projects/atomic-mail-manager"><img src="https://static.pepy.tech/badge/atomic-mail-manager" alt="PyPI Downloads"></a>
</p>

AMM is **not** an email client or server. It opens the official [Atomic Mail](https://atomicmail.io/) website in a normal browser and never bypasses CAPTCHA, MFA, anti-bot protections or account limits. It does not use IMAP/SMTP/POP3/JMAP.

## ✨ Features

- 🔐 Encrypted local credential vault (Fernet) — passwords are never shown in the UI, logged or written to SQLite (they are only written to a confirmed plain-text export)
- 🧩 One shared Chromium process with an isolated, non-persistent browser context per active account, each backed by its own small encrypted state file (cookies, localStorage, IndexedDB); started lazily, LRU-capped (max 3 concurrent contexts)
- ⚡ Bulk auto sign-in — 3 contexts sign in in parallel after a CSV / TXT / JSON import
- 📥 Import and export accounts (CSV, TXT, JSON) — exports always show a preview first and include stored passwords; encrypted `.ammbak` backups
- 🔎 Live search, status/group filters, sort, pagination, bulk actions
- 🗂️ Groups, activity log, optional dashboard PIN lock
- 💻 Cross-platform (Windows, macOS, Linux), localhost-only

## 📋 Prerequisites

1. 🐍 **[Python 3.12+](https://www.python.org/downloads/)**
2. 📦 **[uv](https://docs.astral.sh/uv/)** (recommended) or `pip`
3. 🌐 A Chromium-based browser — Playwright's bundled Chromium, or an installed Chrome / Edge / Brave / Chromium

## 📥 Installation

```bash
pip install atomic-mail-manager
```

Or with uv as an isolated CLI tool (installs in its own environment and exposes `am` globally):

```bash
uv tool install atomic-mail-manager
```

Or run from source:

```powershell
uv sync
uv run playwright install chromium        # optional: AMM auto-uses installed Chrome/Edge/Brave/Chromium
```

## 🚀 Usage

```powershell
uv run am                                 # http://127.0.0.1:8710
uv run am --help
uv run am --version
```

After `pip install` or `uv tool install`, use the installed commands directly:

```bash
am                     # start dashboard on http://127.0.0.1:8710
am --port 9000         # custom port
am --data-dir PATH     # custom data directory
atomic-manager         # same CLI under its full name
```

`am` and `atomic-manager` are two names for the same command (`app.cli:main`).

Runtime data (SQLite database, settings, `browser_states/`, `backups/`, logs) lives outside the source tree in `~/.config/atomic-mail-manager/` on every OS — Windows (`%USERPROFILE%\.config\atomic-mail-manager`), Linux and macOS (`$HOME/.config/atomic-mail-manager`). Older versions also kept `browser_profiles/` (full Chromium profiles); AMM no longer uses it and never deletes it on its own — see **Settings → Old browser profiles**. Override with `AMM_DATA_DIR` or `am --data-dir PATH`. Never commit these directories.

## 🔑 How login works

1. Add an account: the email (must be `@atomicmail.io`) and **password** are required. The password is saved into the Fernet-encrypted local vault `credentials.vault` (keyed by `master.key` in the data directory; the OS credential manager is never used). It is never shown again after saving. On Edit, the password can be left blank only when one is already stored.
2. Press **Open** (account detail, accounts list, Sessions page, or the account menu's **Sign in / Re-sign in**): one shared Chromium process starts lazily (if not already running) and opens an isolated, non-persistent browser context for the account, restored from that account's encrypted state file `browser_states/account_NNN.state` (if one exists), and opens the Atomic Mail mailbox entry, `https://atomicmail.io/app/mailbox/`. The site itself routes that URL: a valid saved session lands on `/app/mailbox/<id>`; without one it redirects to `/app/auth/sign-in` after a few seconds. (Opening `/app/auth/sign-in` directly does not redirect by session, which is why AMM does not open it; the Login URL setting is only used as the entry for other hosts.)
3. An existing valid session therefore shows the mailbox immediately and is marked **Logged in**; only the site's own redirect to the sign-in form marks a previously logged-in account **Session expired**.
4. Wait — there is no manual "fill the form" step. When the page is the sign-in form, AMM types the stored email and password into the official two-step sign-in form and presses the site's own buttons automatically. CAPTCHA / MFA are never bypassed — AMM pauses and leaves the window to you if they appear. A wrong password is shown as a warning quickly from the site's own error message; other outcomes are "submitted" (sign-in clicked, mailbox not detected in time) or "manual" (something unexpected appeared; finish it in the browser window). The stored password is only typed when the page is HTTPS and on the exact `atomicmail.io` / `www.atomicmail.io` origin; anywhere else AMM leaves the form to you.
5. After a CAPTCHA / MFA pause, press **Check status** (the dashboard also polls) to record the result in the account. A successful sign-in saves the account's browser state (cookies, localStorage, IndexedDB) encrypted into `browser_states/account_NNN.state`. State is saved after sign-in/session transitions, and before a context is closed manually, evicted by the LRU cap, swept as idle, or closed at shutdown. It is restored the next time the account is opened; accounts never share cookies or storage.

Only up to *Maximum active browser contexts* (default 3) contexts run at once inside the one shared browser — the least-recently-used context is closed first, after its state is saved. Idle contexts are swept after the configured inactivity timeout (state saved first). Closing a context or quitting the app never deletes saved state. Deleting an account or **Reset browser state** deletes only that account's state file. If a state file cannot be read or decrypted, the error is surfaced (activity log / flash message) rather than ignored — use **Reset browser state** and sign in again. State files are encrypted with `master.key`, separate from the credential vault, written atomically, and restricted to your user.

**Known restoration limits:** Playwright's storage state does not include `sessionStorage`, so a site that keeps sign-in only there may ask you to sign in again after the context closes. Restoring cookies/localStorage/IndexedDB does not guarantee the site still considers the session valid; if it lands on the sign-in page, press **Open** (or **Auto sign in**) and AMM signs in automatically with the stored password. IndexedDB state requires Playwright >= 1.51 (enforced in `pyproject.toml`).

## 📥 Bulk import (CSV, TXT, JSON)

**Import** is a single form. It accepts CSV, JSON, or a TXT list with one account per line:

```
account1@atomicmail.io example-password
account2@atomicmail.io example-password2
```

In the TXT format the email is the first whitespace-separated token and the password is the second; the rest of the line is **ignored**. CSV files use the usual columns plus an optional `password` column; JSON is a list of objects with a `password` key, or a list of `"email password …"` strings. Anything after the password on a line is dropped while parsing and is never stored, shown in the preview, written to the database or logged. Recovery seed phrases are never stored by AMM — leave them out of import files, or if a file already contains them they are simply ignored.

On confirm, new accounts are created, each new row's password is stored in the encrypted credential vault, and AMM then starts **Auto sign in** for those new accounts (CAPTCHA / MFA still pause for you in the browser window). The flash message reports how many signed in and how many need attention; results are on the Sessions page. Existing accounts are skipped and keep their details and stored password.

**Export** (the Export page, the accounts list's bulk *Preview export* actions, or `/accounts/export?ids=…&fmt=…`) always opens the preview first: it shows the accounts that will be exported, the format and whether each has a stored password (never the password value). Nothing downloads until you confirm **Download with passwords**. Formats: CSV (header `email,password,display_name,group,description,notes,favorite`), JSON (an array of objects with those keys, re-importable) and TXT (one `email password` line per account, re-importable, the same format the Import page accepts; accounts without a stored password have an empty password field). The export file is plain text — keep it private. Exports are noted in the activity log (count and format only).

## 🌐 Browser

You do not need `playwright install chromium`: if Playwright's bundled Chromium is missing, AMM automatically uses an already-installed Chromium-based browser (Chrome, Edge, Brave or Chromium) found in its standard install location, or the full path you set under **Settings → Browser executable**. Because contexts are non-persistent and restored from saved storage state rather than a Chromium profile directory, switching browser families keeps the same saved state; if a site rejects the restored session, sign in again.

## ✅ Verification limits (read this)

- The Atomic Mail two-step sign-in selectors (`input[name="username"]`, `button[data-testid="login-submit"]`, `input[data-testid="login-password-input"]`, `button[data-testid="login-signin-button"]`) and the error element `[data-testid="login-error-message"]` were confirmed against the live sign-in page with Playwright. A wrong password shows that error quickly; a successful sign-in lands in `/app/mailbox/<id>`.
- Live-checked routing (Playwright, fresh and saved sessions): `/app/mailbox/` with a valid session goes `/app/mailbox/loading` → `/app/mailbox/<id>` in ~4 s; without a session it lands on `/app/auth/sign-in` in ~3 s; `/app/auth/sign-in` itself stays put even with a valid session. AMM waits out the loading route (up to 20 s) before judging the session. For any other host in `Settings → Login URL` AMM opens that URL as-is and follows a single visible "Log in / Sign in" link.
- Login-field and success detection are still heuristic: a visible password field means **authentication required**; a settled page on the same site without one means **logged in** (the transient `/app`, `/app/mailbox` and `/app/mailbox/loading` routes are waited out first and never count as logged in or expired). Adjust the selectors in `app/services/browser_service.py` if Atomic Mail changes its page.
- Auto sign in never bypasses CAPTCHA / MFA / anti-bot checks; it stops and hands back to you.
- If Atomic Mail limits concurrent sessions, AMM reports it and does not work around it.

## 🔒 Security

- Binds to `127.0.0.1` only. Single-user, no remote access.
- Passwords: encrypted local vault (`credentials.vault`, Fernet-encrypted with `master.key`) under opaque random references; SQLite stores only the reference. Passwords are never rendered in the dashboard, logged, or written to the Windows Credential Manager / OS keyring; they are written in plain text only into an export you preview and confirm on the Export page (CSV/JSON/TXT).
- CSRF: double-submit cookie (`amm_csrf`) required on every mutating request.
- Optional dashboard PIN (PBKDF2-SHA256), lock screen on startup and after idle timeout.
- Encrypted backups (`.ammbak`): Fernet with the data directory's `master.key` (wrapped by Windows DPAPI for the current user on Windows, a user-only file elsewhere) — restorable only with that data directory.
- Saved browser states (`browser_states/account_NNN.state`) contain authenticated-session data (cookies, localStorage, IndexedDB) encrypted with `master.key`; they are separate from the credential vault, created with user-only permissions (`icacls` on Windows), written atomically, and excluded from git. Legacy `browser_profiles/` folders also contain authenticated sessions — delete them only via **Settings → Old browser profiles** (confirmation required, deletes only that folder; accounts may need to sign in again).

## 🧪 Tests

```powershell
uv run pytest -q
uv run ruff check .
```

Tests use fake Playwright objects and an in-memory credential backend; no network or real browser is used.

## ❓ Troubleshooting

- 🔐 Check **Settings** if the dashboard does not open `http://127.0.0.1:8710` — the port can be changed with `am --port PORT`.
- 🌐 If no browser launches, set **Settings → Browser executable** to your Chrome / Edge / Brave path.
- 👤 CAPTCHA / MFA accounts pause Auto sign in — finish the sign-in in the opened browser window, then press **Check status**.
- 🧹 Saved browser states, legacy profiles and the credential vault live in `~/.config/atomic-mail-manager/` — delete that folder only if you want to reset all data. To free space from old full Chromium profiles, use **Settings → Old browser profiles → Delete old browser profiles** (or **Reset browser state** on a single account).

## ⚠️ Disclaimer

> This project is for educational and personal account-management purposes only. Please respect [Atomic Mail](https://atomicmail.io/)'s terms of service and applicable laws. This tool is not affiliated with, maintained, authorized, sponsored, or officially associated with Atomic Mail. You are solely responsible for your use of this software and for keeping your account credentials safe.

## 👥 Contributors

<a href="https://github.com/ronitanmoy01"><img src="https://github.com/ronitanmoy01.png" width="50" height="50" style="border-radius:50%" alt="ronitanmoy01"/></a>

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

© TanmoyTheBoT 2026
