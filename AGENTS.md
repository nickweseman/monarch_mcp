# AGENTS.md

Local MCP server deployment for Monarch Money (based on `robcerda/monarch-mcp-server`) exposing a Streamable HTTP endpoint (`http://127.0.0.1:8842/mcp`, dual-auth gated with static bearer token OR OAuth 2.1, also published at `https://<custom domain>/mcp` through a Cloudflare Tunnel) and a `stdio` entrypoint so LLM agents can query and manage all Monarch accounts, including Finicity-linked accounts omitted by Monarch's official MCP endpoint.

## Status (as of 2026-12-21)

- **Dual auth (static bearer + OAuth 2.1) complete and verified live locally and through the Cloudflare Tunnel on the custom domain (2026-12-21).**
  - Existing static bearer token path is behavior-identical for existing MCP clients (full read/write).
  - OAuth 2.1 Authorization Code + PKCE (`S256`) runs alongside it for OAuth-only MCP clients (e.g. `gemini.google.com` custom MCP): RFC 9728 protected resource metadata (`/.well-known/oauth-protected-resource` and `.../mcp`), RFC 8414 AS metadata (`/.well-known/oauth-authorization-server`), rate-limited/capped RFC 7591 DCR (`POST /oauth/register`), optional static client fallback, CSRF-protected consent screen (`Approve Monarch MCP`) on PIN-gated `/oauth/authorize`, least-privilege server-enforced scopes (`monarch:read`, `monarch:write` — default grant is **read-only**; `monarch:write` is unchecked/opt-in only), strict `aud` binding (`https://<custom domain>/mcp`), and rotating SHA-256-hashed refresh tokens with family-wide reuse revocation.
- Upstream cloned at `6ae1caa` (`robcerda/monarch-mcp-server` `main`), branched locally to `master` with `upstream` = `robcerda/monarch-mcp-server` and `origin` = personal GitHub repo (public, default branch `master`). No upstream source files edited.
- Python 3.12 `.venv` installed from `requirements-lock.txt --require-hashes` + `pip install -e . --no-deps` (`mcp==1.30.0`, `monarchmoneycommunity==1.7.1`, `gql==4.4.0`, `keyring==25.7.0`). `pytest` + `pytest-asyncio` installed unpinned for tests only.
- Tests: `.\.venv\Scripts\python.exe -m pytest -q` → **723 passed, 1 skipped** (upstream 690 + 25 in `tests/test_bearer_auth.py` + 8 in `tests/test_oauth.py`).
- Monarch Money session authenticated via browser cookie (`login_setup.py`, Option 1) and stored in Windows Credential Manager (`auth_mode=cookie`).
- Background Windows Scheduled Task `MonarchMCPServer` running windowless (`pythonw.exe`) on `http://127.0.0.1:8842/mcp` in `bearer+oauth2.1` mode (`MONARCH_MCP_READ_ONLY=0`, 71 tools registered).
- One-click Start Menu shortcut `Re-auth Monarch MCP` (`%APPDATA%\monarch-mcp\reauth.ps1`) and daily health-check task `MonarchMCPHealthCheck` (`%APPDATA%\monarch-mcp\health_check.pyw`) installed and verified `HEALTHY`.

## Where work picks up next

- Dual-auth deployment is live and verified. Optional user check: connect `https://<custom domain>/mcp` in `gemini.google.com` custom MCP dialog in Edge to verify the browser PIN + `Approve Monarch MCP` consent + callback redirect end-to-end.
- If the hostname changes, update git-ignored `data/allowed_hosts.txt` and `data/public_url.txt`, then restart `MonarchMCPServer`.
- Pull upstream updates only on breakage or user request (see "Decided: do not raise again"), via the steps in Working rules.

## Dual Auth (Static Bearer + OAuth 2.1)

- **Cloudflare Access model (already configured by user on the custom domain):**
  - Whole-host One-time PIN app (path blank) gates `/`, `/health`, and `/oauth/authorize`.
  - AI bypass policies cover the 4 machine-to-machine paths: `/mcp`, `/.well-known/oauth-*`, `/oauth/token`, `/oauth/register`.
  - No Cloudflare service tokens (dashboard secret display is broken in the user's UI).
- **Code (local additions, no upstream file edited):**
  - `src/monarch_mcp_server/bearer_auth.py`: `install(mcp, oauth_server=...)` mounts OAuth routes (when configured), adds `BearerAuthMiddleware` outermost, and wraps `mcp._tool_manager.call_tool` to enforce per-request scopes (`MUTATING_TOOLS` from `read_only.py` require `monarch:write`; all other tools require `monarch:read`). Static bearer grants both scopes; unauthenticated requests get `401` `{"error": "unauthorized"}` with `WWW-Authenticate: Bearer resource_metadata="https://<custom domain>/.well-known/oauth-protected-resource"` (RFC 9728). Duplicate `Authorization` headers are rejected. `stdio` is unaffected.
  - `src/monarch_mcp_server/oauth.py`: self-contained OAuth 2.1 AS + RFC 9728/8414 metadata + rate-limited/capped RFC 7591 DCR (`10/hour`, max `25` clients) + optional static client fallback + CSRF-protected `Approve Monarch MCP` consent form (default checked: `monarch:read` only; `monarch:write` unchecked opt-in) + HS256 audience-bound JWTs + rotating SHA-256-hashed refresh tokens with family-wide reuse revocation.
- **Consent page CSP gotcha:** Do NOT add `form-action 'self'` to `/oauth/authorize`'s `Content-Security-Policy` — Chromium/Edge enforces `form-action` on the `302` redirect target (`https://oauth-redirect.googleusercontent.com/...`), which blocks OAuth callback completion.
- **Fail closed:** `bearer_auth.install()` raises `BearerAuthConfigError` if the static bearer digest is missing or malformed; `run_server.pyw` logs `NOT STARTING: ...` to `server.log` and exits. If `data/public_url.txt` is absent, OAuth is disabled and static bearer continues unchanged.
- **Where secrets & OAuth state live (never in git, logs, or chat):**
  - Windows Credential Manager (`monarch-mcp`): `bearer_sha256` (static bearer SHA-256 hash read by server) and `bearer_token_local` (raw static bearer read only by `health_check.pyw` and `reauth.ps1`). Raw static token also in user's password manager.
  - Git-ignored `data/` directory:
    - `data/allowed_hosts.txt` — custom domain hostname for upstream's Host header check.
    - `data/public_url.txt` — canonical public origin (`https://<custom domain>`, no trailing slash) used for `issuer`, `resource` (`<origin>/mcp`), `aud`, and `resource_metadata`.
    - `data/oauth_signing_key.txt` — auto-generated 48-byte HS256 signing key for OAuth access tokens.
    - `data/oauth_store.json` — registered DCR clients, SHA-256-hashed refresh tokens (never plaintext), and revoked token families.
    - `data/oauth_static_client.json` (optional) — pre-configured static `client_id` / `client_secret` (or `client_secret_hash`) + optional `redirect_uris` fallback.
- **How to instantly revoke ALL OAuth grants (without affecting static bearer clients):**
  1. Delete `data/oauth_signing_key.txt` (invalidates every outstanding OAuth access token immediately on restart) and `data/oauth_store.json` (deletes all refresh tokens and DCR clients).
  2. Restart `MonarchMCPServer`: `Stop-ScheduledTask MonarchMCPServer; Start-ScheduledTask MonarchMCPServer`. A fresh signing key is auto-generated; static bearer tokens in Windows Credential Manager (`monarch-mcp`) are completely unaffected.
- **Mint / rotate static bearer token:**
  1. `& "<repo>\.venv\Scripts\python.exe" -m monarch_mcp_server.bearer_auth mint` — generates `secrets.token_urlsafe(32)`, updates both Credential Manager entries, copies the token to the clipboard via `clip.exe`.
  2. Save the clipboard into the password manager entry (replace old token); copy something else to clear the clipboard.
  3. `Stop-ScheduledTask MonarchMCPServer; Start-ScheduledTask MonarchMCPServer`.
  4. Update every static-bearer MCP client with the new token. Local scripts pick it up from Credential Manager automatically.
  5. Verify: run `.\.venv\Scripts\python.exe "$env:APPDATA\monarch-mcp\health_check.pyw"` and check `health_check.log` ends with `HEALTHY`.
- **Health check toasts:** a 401 or missing local token shows "Monarch MCP Bearer Token Problem" (rotate/mint, not re-auth); other failures keep the original re-auth toast.

## Layout

- Repo root: upstream `robcerda/monarch-mcp-server` source (`src/monarch_mcp_server/`, `login_setup.py`, `requirements-lock.txt`, `pyproject.toml`) plus local additions that edit no upstream file: `AGENTS.md`, `CLAUDE.md`, `.gitattributes`, `src/monarch_mcp_server/bearer_auth.py`, `src/monarch_mcp_server/oauth.py`, `tests/test_bearer_auth.py`, `tests/test_oauth.py`, and `.gitignore` lines for `data/` and `.claude/`.
- `.venv/` (git-ignored): Python 3.12 virtual environment with hash-pinned dependencies.
- `data/` (git-ignored): local runtime config (`allowed_hosts.txt`, `public_url.txt`, `oauth_signing_key.txt`, `oauth_store.json`, optional `oauth_static_client.json`).
- Local runtime/ops files (outside repo, in `%APPDATA%\monarch-mcp\` so `git status` stays clean for upstream pulls):
  - `run_server.pyw`: windowless launcher for `MonarchMCPServer` (redirects stdout/stderr to `server.log`, sets `MONARCH_MCP_READ_ONLY=0`, builds `OAuthServer` from `data/public_url.txt`, calls `bearer_auth.install(mcp, oauth_server=...)` and refuses to start if it fails, adds `--allowed-host` per line of `data/allowed_hosts.txt`, binds `127.0.0.1:8842`).
  - `reauth.ps1`: interactive re-auth helper triggered by Start Menu shortcut `Re-auth Monarch MCP`.
  - `health_check.pyw`: daily check against `http://127.0.0.1:8842/mcp` (`get_accounts`, with the local bearer token), logs to `health_check.log`, fires a Windows toast on failure.
  - `server.log` / `health_check.log`: runtime logs.
- Start Menu shortcut: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Re-auth Monarch MCP.lnk`.

## Rules (do not regress)

- **Loopback binding + dual-auth gate:** The server binds `127.0.0.1:8842` only; remote access is only through the Cloudflare Tunnel. Upstream's transport has no caller auth, so the HTTP server must never start without `bearer_auth.install()` succeeding. Never bind `0.0.0.0`, never remove or bypass the gate, never expose `/`, `/health`, or `/oauth/authorize` without Cloudflare Access PIN.
- **Least-privilege OAuth scopes:** Default OAuth grant must remain read-only (`monarch:read`); `monarch:write` must remain unchecked/opt-in on the consent screen and enforced server-side against `read_only.MUTATING_TOOLS`. Keep `aud` bound to `https://<custom domain>/mcp`, PKCE `S256` mandatory, and refresh tokens SHA-256-hashed only with family-wide reuse revocation.
- **No secrets or personal data in repo:** Keep Monarch cookies, bearer tokens and their hashes, OAuth signing keys/tokens, account counts, the tunnel hostname, and local user paths out of git. Never print or log tokens, keys, or hashes.
- **Port 8842:** Port `8000` (upstream default) is already in use on this machine; keep HTTP bound to `127.0.0.1:8842`.
- **Keep upstream source clean:** Put local Windows launcher/ops scripts in `%APPDATA%\monarch-mcp\`; local code in the repo goes in new files only (`bearer_auth.py`, `oauth.py`, and their tests), never edits to upstream files, so `git merge upstream/main` stays conflict-free.
- **Windows Scheduled Tasks:** Both `MonarchMCPServer` (AtLogOn, Interactive) and `MonarchMCPHealthCheck` (Daily 9:00 AM, StartWhenAvailable, Interactive) must run as the logged-in user (Interactive logon) so DPAPI / Windows Credential Manager and desktop toast notifications work, and must keep the standard user Task Scheduler Author convention.

## Working rules

- Follow global `AGENTS.md` conventions (phase sign-off, absolute dates, LF line endings, public-repo safety, honest verification reporting).
- **Approved deviation from global hosting rules (2026-12-20, extended 2026-12-21, user decision):** global rules say Access with zero bypasses; this project uses Access Bypass policies on `/mcp`, `/.well-known/oauth-*`, `/oauth/token`, and `/oauth/register` (with static bearer + OAuth 2.1 enforced by the server), while `/`, `/health`, and `/oauth/authorize` remain behind whole-host One-time PIN. Agents do not change Cloudflare settings; the user does.
- When updating upstream (`git fetch upstream; git merge upstream/main`), re-run:
  - `.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt --require-hashes`
  - `.\.venv\Scripts\python.exe -m pip install -e . --no-deps`
  - `.\.venv\Scripts\python.exe -m pytest -q` (confirms dual-auth + scope guard still wrap upstream's HTTP app builder and `MUTATING_TOOLS`)
  - `Stop-ScheduledTask MonarchMCPServer; Start-ScheduledTask MonarchMCPServer`
  - `git push` (local `master` tracks `origin/master`; plain `git pull` pulls from `origin`, not `upstream`).

## Environment

- Windows 11, PowerShell 5.1, Microsoft Edge (`F12` triggers Print on this keyboard — use `Ctrl+Shift+I` or right-click → Inspect for DevTools).
- Python `3.12.10` (`python` on `PATH`; `uv` and `py` not installed; `.venv` managed via `pip`).
- `cloudflared 2026.12.0` installed; tunnel route and Access rules managed by the user.
- `gh` CLI not on Git Bash `PATH`.

## Decided: do not raise again

- **Cloudflare service tokens for MCP clients** — declined 2026-12-20 — dashboard secret display is broken in the user's UI; bearer token / OAuth 2.1 + Access Bypass used instead.
- **Read-only mode (`MONARCH_MCP_READ_ONLY=1`)** — declined 2026-12-20, re-confirmed the same day after the tunnel was approved — full read/write (`MONARCH_MCP_READ_ONLY=0`) stays for static bearer clients; OAuth clients default to read-only (`monarch:read`) with explicit opt-in for `monarch:write`.
- **Scraping Edge's encrypted cookie DB for unattended re-login** — rejected 2026-12-20 — violates browser/OS security boundaries and Monarch gates programmatic login with CAPTCHA/MFA; replaced with one-click Start Menu re-auth shortcut + daily expiry toast alert.
- **Automatic upstream merging or upstream-change notifications** — declined 2026-12-20 — upstream is merged only when something breaks (daily health-check toast fires and re-auth does not fix it), or when the user asks; auto-merge would bypass review of code with read/write finance access.

## History

- **2026-12-20:** Initial setup from `robcerda/monarch-mcp-server` (`6ae1caa`), static bearer auth (`9b00dca`), through-tunnel custom-domain verification (`d1275cd`), and first push to GitHub (`c12391c`, `64ab6d9`).
- **2026-12-21:** Added dual auth (static bearer OR OAuth 2.1) mirroring `yahoo_mcp`, with `monarch:read` default read-only grant and opt-in `monarch:write` enforced server-side against `read_only.MUTATING_TOOLS`. Verified live on the custom domain: `/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp`, `/.well-known/oauth-authorization-server` → `200`; `/mcp` no-auth → `401` with RFC 9728 `WWW-Authenticate: Bearer resource_metadata=...`; `/oauth/token` empty → `401`; `/oauth/register` `{}` → `400`; `/`, `/health`, `/oauth/authorize` → `302` to Cloudflare Access PIN; static bearer local health check `HEALTHY` and remote `tools/list` = 71 tools; end-to-end live OAuth DCR → consent (default read-only) → token exchange → `/mcp` read succeeded and `delete_transaction` blocked with `Insufficient scope` → refresh rotation + reuse family revocation immediately rejected access token with `401`.
