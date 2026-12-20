# AGENTS.md

Local MCP server deployment for Monarch Money (based on `robcerda/monarch-mcp-server`) exposing a local Streamable HTTP endpoint (`http://127.0.0.1:8842/mcp`) and `stdio` entrypoint so local LLM agents can query and manage all Monarch accounts, including Finicity-linked accounts omitted by Monarch's official MCP endpoint.

## Status (as of 2026-12-20)

- **Setup complete and verified live.**
- Upstream cloned at `6ae1caa` (`robcerda/monarch-mcp-server` `main`), branched locally to `master` with `upstream` = `robcerda/monarch-mcp-server` and `origin` = personal GitHub repo (public, default branch `master`; first pushed 2026-12-20 at `c12391c`).
- Python 3.12 `.venv` installed from `requirements-lock.txt --require-hashes` + `pip install -e . --no-deps` (`mcp==1.30.0`, `monarchmoneycommunity==1.7.1`, `gql==4.4.0`, `keyring==25.7.0`).
- Monarch Money session authenticated via browser cookie (`login_setup.py`, Option 1) and stored in Windows Credential Manager (`auth_mode=cookie`). Temporary `cookie.txt` deleted.
- Background Windows Scheduled Task `MonarchMCPServer` running windowless (`pythonw.exe`) on `http://127.0.0.1:8842/mcp` with full read/write (`MONARCH_MCP_READ_ONLY=0`, 71 tools registered).
- One-click Start Menu shortcut `Re-auth Monarch MCP` (`%APPDATA%\monarch-mcp\reauth.ps1`) and daily health-check task `MonarchMCPHealthCheck` (`%APPDATA%\monarch-mcp\health_check.pyw`) installed and verified end-to-end (including Windows toast notification and live re-auth run).

## Where work picks up next

- Deployment is complete and running locally.
- Future optional work:
  - Wire `http://127.0.0.1:8842/mcp` (or `.venv\Scripts\monarch-mcp-server.exe` for `stdio`) into any local LLM clients as needed.
  - Pull upstream updates only on breakage or user request (see "Decided: do not raise again"), via the steps in Working rules.

## Layout

- Repo root: unmodified upstream `robcerda/monarch-mcp-server` source (`src/monarch_mcp_server/`, `login_setup.py`, `requirements-lock.txt`, `pyproject.toml`) plus `AGENTS.md`, `CLAUDE.md`, and `.gitattributes`.
- `.venv/` (git-ignored): Python 3.12 virtual environment with hash-pinned dependencies.
- Local runtime/ops files (outside repo, in `%APPDATA%\monarch-mcp\` so `git status` stays clean for upstream pulls):
  - `run_server.pyw`: windowless launcher for `MonarchMCPServer` (redirects stdout/stderr to `server.log`, sets `MONARCH_MCP_READ_ONLY=0`, binds `127.0.0.1:8842`).
  - `reauth.ps1`: interactive re-auth helper triggered by Start Menu shortcut `Re-auth Monarch MCP` (opens `https://app.monarch.com` in Edge, reminds user to use `Ctrl+Shift+I` / right-click → Inspect → Network → `graphql` → `cookie:`, reads clipboard, runs `login_setup.py`, deletes temp `cookie.txt` in `finally`, restarts `MonarchMCPServer`, verifies live `/mcp`).
  - `health_check.pyw`: daily check against `http://127.0.0.1:8842/mcp` (`get_accounts`), logs to `health_check.log`, fires a Windows toast notification with Start Menu re-auth instructions on failure.
  - `server.log` / `health_check.log`: runtime logs.
- Start Menu shortcut: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Re-auth Monarch MCP.lnk`.

## Rules (do not regress)

- **Localhost-only binding (`127.0.0.1:8842`):** Upstream HTTP transport does not authenticate callers (Host/Origin DNS-rebinding checks only). Never bind to `0.0.0.0` or expose via tunnel without adding caller authentication first.
- **No secrets or personal data in repo:** Keep Monarch cookies, tokens, account counts, and local user paths out of git. Session credentials live only in Windows Credential Manager.
- **Port 8842:** Port `8000` (upstream default) is already in use on this machine; keep HTTP bound to `127.0.0.1:8842`.
- **Keep upstream source clean:** Put local Windows launcher/ops scripts in `%APPDATA%\monarch-mcp\` unless intentionally diverging from upstream.
- **Windows Scheduled Tasks:** Both `MonarchMCPServer` (AtLogOn, Interactive) and `MonarchMCPHealthCheck` (Daily 9:00 AM, StartWhenAvailable, Interactive) must run as the logged-in user (Interactive logon) so DPAPI / Windows Credential Manager and desktop toast notifications work, and must keep the standard user Task Scheduler Author convention.

## Working rules

- Follow global `AGENTS.md` conventions (phase sign-off, absolute dates, LF line endings, public-repo safety, honest verification reporting).
- When updating upstream (`git fetch upstream; git merge upstream/main`), re-run:
  - `.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt --require-hashes`
  - `.\.venv\Scripts\python.exe -m pip install -e . --no-deps`
  - `Stop-ScheduledTask MonarchMCPServer; Start-ScheduledTask MonarchMCPServer`
  - `git push` (local `master` tracks `origin/master`; plain `git pull` pulls from `origin`, not `upstream`).

## Environment

- Windows 11, PowerShell 5.1, Microsoft Edge (`F12` triggers Print on this keyboard — use `Ctrl+Shift+I` or right-click → Inspect for DevTools).
- Python `3.12.10` (`python` on `PATH`; `uv` and `py` not installed; `.venv` managed via `pip`).
- `cloudflared 2026.12.0` installed (not used; deployment is local-only).

## Decided: do not raise again

- **Remote HTTPS / Cloudflare Tunnel exposure** — declined 2026-12-20 — local PC agents only (`http://127.0.0.1:8842/mcp` + `stdio`).
- **Read-only mode (`MONARCH_MCP_READ_ONLY=1`)** — declined 2026-12-20 — full read/write (`MONARCH_MCP_READ_ONLY=0`) chosen for local-only endpoint.
- **Scraping Edge's encrypted cookie DB for unattended re-login** — rejected 2026-12-20 — violates browser/OS security boundaries and Monarch gates programmatic login with CAPTCHA/MFA; replaced with one-click Start Menu re-auth shortcut + daily expiry toast alert.
- **Automatic upstream merging or upstream-change notifications** — declined 2026-12-20 — upstream is merged only when something breaks (daily health-check toast fires and re-auth does not fix it), or when the user asks; auto-merge would bypass review of code with read/write finance access.

## History

- **2026-12-20:** Initial setup from `robcerda/monarch-mcp-server` (`6ae1caa`). Installed `.venv` from `requirements-lock.txt`, authenticated via browser cookie into Windows Credential Manager, registered `MonarchMCPServer` (`127.0.0.1:8842/mcp`, full read/write) and `MonarchMCPHealthCheck` (daily 9:00 AM toast alert), created `Re-auth Monarch MCP` Start Menu shortcut. Verified live via MCP Streamable HTTP (`initialize`, `list_tools` = 71 tools, `check_auth_status`, `get_accounts`, `get_account_sync_health` confirming Finicity + Plaid + MX connections), verified daily health check + toast notification, and verified full end-to-end re-auth run by user.
