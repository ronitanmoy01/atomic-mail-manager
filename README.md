# Atomic Mail Manager (AMM) 📬

A local, single-user web dashboard for managing 50+ `@atomicmail.io` accounts: account metadata, groups, secure credential storage, isolated persistent Playwright browser profiles (one per account), auto sign-in or guided manual login, import/export, encrypted backups and an activity log.

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.12%2B-blue.svg" alt="Python Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License"></a>
  <a href="https://badge.fury.io/py/atomic-mail-manager"><img src="https://badge.fury.io/py/atomic-mail-manager.svg?nocache=1" alt="PyPI version"></a>
  <a href="https://pepy.tech/projects/atomic-mail-manager"><img src="https://static.pepy.tech/badge/atomic-mail-manager" alt="PyPI Downloads"></a>
</p>

AMM is **not** an email client or server. It opens the official [Atomic Mail](https://atomicmail.io/) website in a normal browser and never bypasses CAPTCHA, MFA, anti-bot protections or account limits. It does not use IMAP/SMTP/POP3/JMAP.

## ✨ Features

- 🔐 Encrypted local credential vault (Fernet) — passwords are never shown, logged, exported or written to SQLite
- 🧩 Per-account persistent browser profiles, started lazily, LRU-capped (max 3 concurrent contexts)
- ⚡ Bulk auto sign-in — 3 profiles sign in in parallel after a CSV / TXT / JSON import
- 📥 Import and export accounts (CSV, TXT, JSON), encrypted `.ammbak` backups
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

Or run from source:

```powershell
uv sync
uv run playwright install chromium        # optional: AMM auto-uses installed Chrome/Edge/Brave/Chromium
```

## 🚀 Usage

```powershell
uv run am                                 # http://127.0.0.1:8000
uv run am --help
uv run am --version
```

After `pip install`, use the installed commands directly:

```bash
am                     # start dashboard on http://127.0.0.1:8000
am --port 9000         # custom port
am --data-dir PATH     # custom data directory
atomic-manager         # same CLI under its full name
```

`am` and `atomic-manager` are two names for the same command (`app.cli:main`).

Runtime data (SQLite database, settings, `browser_profiles/`, `backups/`, logs) lives outside the source tree in `~/.config/atomic-mail-manager/` on every OS — Windows (`%USERPROFILE%\.config\atomic-mail-manager`), Linux and macOS (`$HOME/.config/atomic-mail-manager`). Override with `AMM_DATA_DIR` or `am --data-dir PATH`. Never commit these directories.

## 🔑 How login works

1. Add an account (email must be `@atomicmail.io`). The Add/Edit account form has an optional **Password** field, saved into the Fernet-encrypted local vault `credentials.vault` (keyed by `master.key` in the data directory; the OS credential manager is never used). It is never shown again after saving.
2. Press **Open** — the account's own browser profile directory (`browser_profiles/account_NNN/`) launches lazily and opens the Atomic Mail mailbox entry, `https://atomicmail.io/app/mailbox/`. The site itself routes that URL: a valid saved session lands on `/app/mailbox/<id>`; without one it redirects to `/app/auth/sign-in` after a few seconds. (Opening `/app/auth/sign-in` directly does not redirect by session, which is why AMM does not open it; the Login URL setting is only used as the entry for other hosts.)
3. An existing valid session therefore shows the mailbox immediately and is marked **Logged in**; only the site's own redirect to the sign-in form marks a previously logged-in account **Session expired**.
4. Otherwise press **Auto sign in** (account detail, Sessions page active rows, or the account menu's **Sign in / Re-sign in**): AMM opens the browser profile if needed, types the stored email and password into the official two-step sign-in form and presses the site's own buttons. CAPTCHA / MFA are never bypassed — Auto sign in pauses and leaves the window to you if they appear. A wrong password is shown as a warning quickly from the site's own error message; other outcomes are "submitted" (sign-in clicked, mailbox not detected in time) or "manual". You can also press **Fill login form from stored credential** and submit manually.
5. Press **Check status** (the dashboard also polls) to record the result in the account's profile. Profiles persist across restarts; cookies and local storage are isolated per account.

Only up to *Maximum active browser contexts* (default 3) run at once — the least-recently-used context is closed first and its profile is kept. Idle contexts are swept after the configured inactivity timeout. Closing a context or quitting the app never deletes a profile.

## 📥 Bulk import (CSV, TXT, JSON)

**Import** is a single form. It accepts CSV, JSON, or a TXT list with one account per line:

```
account1@atomicmail.io example-password
account2@atomicmail.io example-password2
```

In the TXT format the email is the first whitespace-separated token and the password is the second; the rest of the line is **ignored**. CSV files use the usual columns plus an optional `password` column; JSON is a list of objects with a `password` key, or a list of `"email password …"` strings. Anything after the password on a line is dropped while parsing and is never stored, shown in the preview, written to the database or logged. Recovery seed phrases are never stored by AMM — leave them out of import files, or if a file already contains them they are simply ignored.

On confirm, new accounts are created, each new row's password is stored in the encrypted credential vault, and AMM then starts **Auto sign in** for those new accounts (CAPTCHA / MFA still pause for you in the browser window). The flash message reports how many signed in and how many need attention; results are on the Sessions page. Existing accounts are skipped and keep their details and stored password.

## 🌐 Browser

You do not need `playwright install chromium`: if Playwright's bundled Chromium is missing, AMM automatically uses an already-installed Chromium-based browser (Chrome, Edge, Brave or Chromium) found in its standard install location, or the full path you set under **Settings → Browser executable**. Note that each account profile is a Chromium profile directory; switching browser families on the same profile can make the site ask you to sign in again.

## ✅ Verification limits (read this)

- The Atomic Mail two-step sign-in selectors (`input[name="username"]`, `button[data-testid="login-submit"]`, `input[data-testid="login-password-input"]`, `button[data-testid="login-signin-button"]`) and the error element `[data-testid="login-error-message"]` were confirmed against the live sign-in page with Playwright. A wrong password shows that error quickly; a successful sign-in lands in `/app/mailbox/<id>`.
- Live-checked routing (Playwright, fresh and saved profiles): `/app/mailbox/` with a valid session goes `/app/mailbox/loading` → `/app/mailbox/<id>` in ~4 s; without a session it lands on `/app/auth/sign-in` in ~3 s; `/app/auth/sign-in` itself stays put even with a valid session. AMM waits out the loading route (up to 20 s) before judging the session. For any other host in `Settings → Login URL` AMM opens that URL as-is and follows a single visible "Log in / Sign in" link.
- Login-field and success detection are still heuristic: a visible password field means **authentication required**; a settled page on the same site without one means **logged in** (the transient `/app`, `/app/mailbox` and `/app/mailbox/loading` routes are waited out first and never count as logged in or expired). Adjust the selectors in `app/services/browser_service.py` if Atomic Mail changes its page.
- Auto sign in never bypasses CAPTCHA / MFA / anti-bot checks; it stops and hands back to you.
- If Atomic Mail limits concurrent sessions, AMM reports it and does not work around it.

## 🔒 Security

- Binds to `127.0.0.1` only. Single-user, no remote access.
- Passwords: encrypted local vault (`credentials.vault`, Fernet-encrypted with `master.key`) under opaque random references; SQLite stores only the reference. No password is ever rendered, logged, exported, or written to the Windows Credential Manager / OS keyring.
- CSRF: double-submit cookie (`amm_csrf`) required on every mutating request.
- Optional dashboard PIN (PBKDF2-SHA256), lock screen on startup and after idle timeout.
- Encrypted backups (`.ammbak`): Fernet with the data directory's `master.key` (wrapped by Windows DPAPI for the current user on Windows, a user-only file elsewhere) — restorable only with that data directory.
- Browser profiles contain authenticated sessions; they are created with user-only permissions (`icacls` on Windows) and excluded from git.

## 🧪 Tests

```powershell
uv run pytest -q
uv run ruff check .
```

Tests use fake Playwright objects and an in-memory credential backend; no network or real browser is used.

## ❓ Troubleshooting

- 🔐 Check **Settings** if the dashboard does not open `http://127.0.0.1:8000` — the port can be changed with `am --port PORT`.
- 🌐 If no browser launches, set **Settings → Browser executable** to your Chrome / Edge / Brave path.
- 👤 CAPTCHA / MFA accounts pause Auto sign in — finish the sign-in in the opened browser window, then press **Check status**.
- 🧹 Profiles and the credential vault live in `~/.config/atomic-mail-manager/` — delete that folder only if you want to reset all data.

## ⚠️ Disclaimer

> This project is for educational and personal account-management purposes only. Please respect [Atomic Mail](https://atomicmail.io/)'s terms of service and applicable laws. This tool is not affiliated with, maintained, authorized, sponsored, or officially associated with Atomic Mail. You are solely responsible for your use of this software and for keeping your account credentials safe.

## 👥 Contributors

<a href="https://github.com/ronitanmoy01"><img src="https://github.com/ronitanmoy01.png" width="50" height="50" style="border-radius:50%" alt="ronitanmoy01"/></a>

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

© TanmoyTheBoT 2026
