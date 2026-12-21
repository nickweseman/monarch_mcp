# AGENTS.md

Local MCP server deployment for Monarch Money (based on `robcerda/monarch-mcp-server`) exposing a Streamable HTTP endpoint (`http://127.0.0.1:8842/mcp`, bearer-token gated, also published at `https://<custom domain>/mcp` through a Cloudflare Tunnel) and a `stdio` entrypoint so LLM agents can query and manage all Monarch accounts, including Finicity-linked accounts omitted by Monarch's official MCP endpoint.

## Status (as of 2026-12-20)

- **Setup complete and verified live. Bearer-token auth on HTTP added (`9b00dca`) and verified locally and through the Cloudflare Tunnel on the custom domain (2026-12-20).** Tunnel route, main Access app (One-time PIN) and `/mcp` Bypass app are configured by the user; the hostname lives only in git-ignored `data/allowed_hosts.txt`.
- Upstream cloned at `6ae1caa` (`robcerda/monarch-mcp-server` `main`), branched locally to `master` with `upstream` = `robcerda/monarch-mcp-server` and `origin` = personal GitHub repo (public, default branch `master`; first pushed 2026-12-20 at `c12391c`).
- Python 3.12 `.venv` installed from `requirements-lock.txt --require-hashes` + `pip install -e . --no-deps` (`mcp==1.30.0`, `monarchmoneycommunity==1.7.1`, `gql==4.4.0`, `keyring==25.7.0`). `pytest` + `pytest-asyncio` installed unpinned for tests only.
- Tests: `.\.venv\Scripts\python.exe -m pytest -q` → **715 passed, 1 skipped** (upstream 690 + 25 in `tests/test_bearer_auth.py`).
- Monarch Money session authenticated via browser cookie (`login_setup.py`, Option 1) and stored in Windows Credential Manager (`auth_mode=cookie`). Temporary `cookie.txt` deleted.
- Background Windows Scheduled Task `MonarchMCPServer` running windowless (`pythonw.exe`) on `http://127.0.0.1:8842/mcp` with full read/write (`MONARCH_MCP_READ_ONLY=0`, 71 tools registered), bearer gate active.
- One-click Start Menu shortcut `Re-auth Monarch MCP` (`%APPDATA%\monarch-mcp\reauth.ps1`) and daily health-check task `MonarchMCPHealthCheck` (`%APPDATA%\monarch-mcp\health_check.pyw`) installed; both send the bearer token and were re-verified live after the auth change.

## Where work picks up next

- Deployment complete, local and remote. No open work.
- Wire the endpoint (local `http://127.0.0.1:8842/mcp` or `https://<custom domain>/mcp`) into LLM clients as needed; every HTTP client must send `Authorization: Bearer <token>`.
- If the hostname changes, update `data/allowed_hosts.txt` and restart `MonarchMCPServer` (otherwise the Host check answers 421).
- Pull upstream updates only on breakage or user request (see "Decided: do not raise again"), via the steps in Working rules.

## Bearer auth

- **Model:** Cloudflare Access (One-time PIN) covers browser paths; `/mcp` has an Access Bypass policy, so the server's own bearer token is the gate for MCP clients. No Cloudflare service tokens (the dashboard's secret display is broken in the user's UI). Same pattern as the user's Yahoo MCP project.
- **Code:** `src/monarch_mcp_server/bearer_auth.py` (local addition, no upstream file edited). `install(mcp)` wraps `mcp.streamable_http_app` and adds `BearerAuthMiddleware` outermost, so every HTTP request on every path without a valid `Authorization: Bearer <token>` gets 401 `{"error": "unauthorized"}` + `WWW-Authenticate: Bearer` before routing, the Host/Origin check, or the session manager (no session, no tool call). Duplicate `Authorization` headers are rejected. Comparison is `hmac.compare_digest` of SHA-256 hex digests. `stdio` is not affected.
- **Fail closed:** `install()` raises `BearerAuthConfigError` if the digest is missing or not 64 lowercase/uppercase hex chars; `run_server.pyw` logs `NOT STARTING: ...` to `server.log` and exits, so HTTP never runs ungated.
- **Where secrets live (Windows Credential Manager, service `monarch-mcp`):**
  - `bearer_sha256`: SHA-256 hex digest the server reads. Only the hash is read by the server.
  - `bearer_token_local`: raw token, read only by local clients (`health_check.pyw`, `reauth.ps1` verify step). Accepted tradeoff: DPAPI-protected under the user's login; the alternative was dropping the daily health check.
  - Raw token also in the user's password manager. Never in git, logs, chat or command output.
- **Mint / rotate:**
  1. `& "<repo>\.venv\Scripts\python.exe" -m monarch_mcp_server.bearer_auth mint` — generates `secrets.token_urlsafe(32)` (256 bits), writes both Credential Manager entries (replacing old ones), copies the token to the clipboard via `clip.exe`, prints only a confirmation.
  2. Save the clipboard into the password manager entry (replace the old token); copy something else to clear the clipboard.
  3. `Stop-ScheduledTask MonarchMCPServer; Start-ScheduledTask MonarchMCPServer` (the digest is read at startup, so the old token works until restart).
  4. Update every remote MCP client with the new token. Local scripts pick it up from Credential Manager automatically.
  5. Verify: run `.\.venv\Scripts\python.exe "$env:APPDATA\monarch-mcp\health_check.pyw"` and check the last line of `health_check.log` says `HEALTHY`.
- **Re-verify (none of these print the token):**
  - Gate rejects, local and remote (expect `401` each):
    `curl.exe -s -o NUL -w "%{http_code}\n" -X POST http://127.0.0.1:8842/mcp`
    `curl.exe -s -o NUL -w "%{http_code}\n" -X POST -H "Authorization: Bearer wrong" https://<custom domain>/mcp`
    (a `302` on `/mcp` remotely means the Access Bypass is not matching; Access is answering instead of the server.)
  - Correct token, local: run the health check (above) and expect `HEALTHY` in `health_check.log`.
  - Correct token, remote: `& "<repo>\.venv\Scripts\python.exe" -c "import asyncio,keyring;from mcp import ClientSession;from mcp.client.streamable_http import streamablehttp_client as c;t=keyring.get_password('monarch-mcp','bearer_token_local');exec('async def m():\n async with c(\'https://<custom domain>/mcp\',headers={\'Authorization\':\'Bearer \'+t}) as (r,w,_):\n  async with ClientSession(r,w) as s:\n   await s.initialize();print(len((await s.list_tools()).tools),\'tools\')');asyncio.run(m())"` and expect `71 tools`.
- **Health check toasts:** a 401 or missing local token shows "Monarch MCP Bearer Token Problem" (rotate/mint, not re-auth); other failures keep the original re-auth toast.

## Layout

- Repo root: upstream `robcerda/monarch-mcp-server` source (`src/monarch_mcp_server/`, `login_setup.py`, `requirements-lock.txt`, `pyproject.toml`) plus local additions that edit no upstream file: `AGENTS.md`, `CLAUDE.md`, `.gitattributes`, `src/monarch_mcp_server/bearer_auth.py`, `tests/test_bearer_auth.py`, and `.gitignore` lines for `data/allowed_hosts.txt` and `.claude/`.
- `.venv/` (git-ignored): Python 3.12 virtual environment with hash-pinned dependencies.
- `data/allowed_hosts.txt` (git-ignored, optional): extra Host values (tunnel hostname), one per line, `#` comments allowed; read by `run_server.pyw` and passed as `--allowed-host`.
- Local runtime/ops files (outside repo, in `%APPDATA%\monarch-mcp\` so `git status` stays clean for upstream pulls):
  - `run_server.pyw`: windowless launcher for `MonarchMCPServer` (redirects stdout/stderr to `server.log`, sets `MONARCH_MCP_READ_ONLY=0`, calls `bearer_auth.install(mcp)` and refuses to start if it fails, adds `--allowed-host` per line of `data/allowed_hosts.txt`, binds `127.0.0.1:8842`).
  - `reauth.ps1`: interactive re-auth helper triggered by Start Menu shortcut `Re-auth Monarch MCP` (opens `https://app.monarch.com` in Edge, reminds user to use `Ctrl+Shift+I` / right-click → Inspect → Network → `graphql` → `cookie:`, reads clipboard, runs `login_setup.py`, deletes temp `cookie.txt` in `finally`, restarts `MonarchMCPServer`, verifies live `/mcp` with the local bearer token).
  - `health_check.pyw`: daily check against `http://127.0.0.1:8842/mcp` (`get_accounts`, with the local bearer token), logs to `health_check.log`, fires a Windows toast on failure (token-problem toast or re-auth toast).
  - `server.log` / `health_check.log`: runtime logs.
- Start Menu shortcut: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Re-auth Monarch MCP.lnk`.

## Rules (do not regress)

- **Loopback binding + bearer gate:** The server binds `127.0.0.1:8842` only; remote access is only through the Cloudflare Tunnel. Upstream's transport has no caller auth, so the HTTP server must never start without `bearer_auth.install()` succeeding. Never bind `0.0.0.0`, never remove or bypass the gate, never add an unauthenticated route.
- **No secrets or personal data in repo:** Keep Monarch cookies, bearer tokens and their hashes, account counts, the tunnel hostname, and local user paths out of git. Credentials live only in Windows Credential Manager (and the user's password manager for the raw token). Never print or log the token or hash.
- **Port 8842:** Port `8000` (upstream default) is already in use on this machine; keep HTTP bound to `127.0.0.1:8842`.
- **Keep upstream source clean:** Put local Windows launcher/ops scripts in `%APPDATA%\monarch-mcp\`; local code in the repo goes in new files only (currently `bearer_auth.py` + its test), never edits to upstream files, so `git merge upstream/main` stays conflict-free.
- **Windows Scheduled Tasks:** Both `MonarchMCPServer` (AtLogOn, Interactive) and `MonarchMCPHealthCheck` (Daily 9:00 AM, StartWhenAvailable, Interactive) must run as the logged-in user (Interactive logon) so DPAPI / Windows Credential Manager and desktop toast notifications work, and must keep the standard user Task Scheduler Author convention.

## Working rules

- Follow global `AGENTS.md` conventions (phase sign-off, absolute dates, LF line endings, public-repo safety, honest verification reporting).
- **Approved deviation from global hosting rules (2026-12-20, user decision):** global rules say Access with zero bypasses; this project uses an Access Bypass policy on `/mcp`, with the server bearer token as that path's gate, and no Cloudflare service tokens. Agents do not change Cloudflare settings; the user does.
- When updating upstream (`git fetch upstream; git merge upstream/main`), re-run:
  - `.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt --require-hashes`
  - `.\.venv\Scripts\python.exe -m pip install -e . --no-deps`
  - `.\.venv\Scripts\python.exe -m pytest -q` (confirms the bearer gate still wraps upstream's HTTP app builder)
  - `Stop-ScheduledTask MonarchMCPServer; Start-ScheduledTask MonarchMCPServer`
  - `git push` (local `master` tracks `origin/master`; plain `git pull` pulls from `origin`, not `upstream`).

## Environment

- Windows 11, PowerShell 5.1, Microsoft Edge (`F12` triggers Print on this keyboard — use `Ctrl+Shift+I` or right-click → Inspect for DevTools).
- Python `3.12.10` (`python` on `PATH`; `uv` and `py` not installed; `.venv` managed via `pip`).
- `cloudflared 2026.12.0` installed; tunnel route for this app is the user's step.
- `gh` CLI not on Git Bash `PATH`.

## Decided: do not raise again

- **Cloudflare service tokens for MCP clients** — declined 2026-12-20 — dashboard secret display is broken in the user's UI; bearer token on `/mcp` + Access Bypass used instead.
- **Read-only mode (`MONARCH_MCP_READ_ONLY=1`)** — declined 2026-12-20, re-confirmed the same day after the tunnel was approved — full read/write (`MONARCH_MCP_READ_ONLY=0`) stays with the endpoint remotely reachable behind the bearer token.
- **Scraping Edge's encrypted cookie DB for unattended re-login** — rejected 2026-12-20 — violates browser/OS security boundaries and Monarch gates programmatic login with CAPTCHA/MFA; replaced with one-click Start Menu re-auth shortcut + daily expiry toast alert.
- **Automatic upstream merging or upstream-change notifications** — declined 2026-12-20 — upstream is merged only when something breaks (daily health-check toast fires and re-auth does not fix it), or when the user asks; auto-merge would bypass review of code with read/write finance access.

## History

- **2026-12-20:** Initial setup from `robcerda/monarch-mcp-server` (`6ae1caa`). Installed `.venv` from `requirements-lock.txt`, authenticated via browser cookie into Windows Credential Manager, registered `MonarchMCPServer` (`127.0.0.1:8842/mcp`, full read/write) and `MonarchMCPHealthCheck` (daily 9:00 AM toast alert), created `Re-auth Monarch MCP` Start Menu shortcut. Verified live via MCP Streamable HTTP (`initialize`, `list_tools` = 71 tools, `check_auth_status`, `get_accounts`, `get_account_sync_health` confirming Finicity + Plaid + MX connections), verified daily health check + toast notification, and verified full end-to-end re-auth run by user.
- **2026-12-20:** "Remote HTTPS / Cloudflare Tunnel exposure" (declined earlier the same day) reversed by the user: tunnel + Access PIN + `/mcp` Bypass + server bearer token. Added `bearer_auth.py`, token minted by the user, launcher/health check/re-auth updated. Live local verification on `127.0.0.1:8842`: no token, wrong token, Basic scheme, `GET /mcp`, `/`, `/health`, `/mcp/` → all 401 with no session header and no data; correct token → `tools/list` = 71 tools, `get_accounts` OK; health check `HEALTHY`; re-auth verify step OK; `server.log` / `health_check.log` contain neither token nor hash. Committed as `9b00dca`.
- **2026-12-20:** Through-tunnel verification on the custom domain after the user added the `/mcp` Bypass app: before the Bypass, every `/mcp` request got 302 to the Access login and none reached the server. After it, with no token or a wrong token, `POST /mcp` got 401 from the server (`WWW-Authenticate: Bearer`, no session header, no data). With the correct token, `tools/list` returned 71 tools. `GET /` still got 302 to Access. Committed as `d1275cd`. The same day, the user confirmed read/write stays.
- **2026-12-20 (same session, earlier):** First push of `master` to the empty GitHub repo; GitHub default branch confirmed `master`. Decided to merge upstream only on breakage or on request (`64ab6d9`).
