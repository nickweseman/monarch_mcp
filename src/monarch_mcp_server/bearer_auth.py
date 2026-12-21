"""Dual-auth gate (static bearer token OR OAuth 2.1) for Streamable HTTP (local addition).

Not part of upstream. Upstream's HTTP transport validates Host/Origin only and
does not authenticate callers, so anything that can reach the port can call
every tool. This module puts an ASGI auth check in front of the whole HTTP app:

- Static bearer token (existing path, behavior-identical for Claude/Muse):
  constant-time SHA-256 digest check against Windows Credential Manager; grants
  full ``monarch:read`` + ``monarch:write`` scopes.
- OAuth 2.1 access token (optional, enabled when ``oauth_server`` is provided):
  HS256 audience-bound JWT verified via ``OAuthServer.verify_access_token``;
  grants only the token's approved scopes (``monarch:read`` by default,
  ``monarch:write`` only if explicitly approved on the consent screen).
- When ``oauth_server`` is configured, OAuth discovery/DCR/authorize/token
  routes are mounted and exempted from bearer auth, and 401 responses advertise
  ``WWW-Authenticate: Bearer resource_metadata="<issuer>/.well-known/oauth-protected-resource"``
  per RFC 9728.
- Server-side scope enforcement wraps ``mcp._tool_manager.call_tool`` so
  mutating tools (``read_only.MUTATING_TOOLS``) require ``monarch:write`` and
  all other tools require ``monarch:read``.

Activation is explicit: call :func:`install` before ``app.main()``. stdio is
unaffected. If the static bearer digest cannot be loaded, :func:`install`
raises, so the server refuses to start rather than running ungated.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

from monarch_mcp_server.read_only import MUTATING_TOOLS

if TYPE_CHECKING:
    from monarch_mcp_server.oauth import OAuthServer

KEYRING_SERVICE = "monarch-mcp"
HASH_USERNAME = "bearer_sha256"
LOCAL_TOKEN_USERNAME = "bearer_token_local"

ALL_MONARCH_SCOPES: frozenset[str] = frozenset({"monarch:read", "monarch:write"})

_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_MAX_TOKEN_LENGTH = 2048
_SCOPE_STATE_KEY = "monarch_auth_principal"
_AUTH_ENFORCED_KEY = "monarch_auth_enforced"


@dataclass(frozen=True)
class AuthPrincipal:
    kind: str  # "static_bearer" | "oauth"
    scopes: frozenset[str]
    client_id: str | None = None


_CURRENT_PRINCIPAL: ContextVar[AuthPrincipal | None] = ContextVar(
    "monarch_mcp_principal", default=None
)


class BearerAuthConfigError(RuntimeError):
    """The expected token digest is missing or malformed."""


def hash_token(token: str) -> str:
    """SHA-256 hex digest of a token, as stored server side."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _validate_digest(value: str | None) -> str:
    if value is None:
        raise BearerAuthConfigError(
            f"No bearer token hash in Windows Credential Manager "
            f"({KEYRING_SERVICE} / {HASH_USERNAME}); refusing to start HTTP "
            f"transport without caller authentication."
        )
    digest = value.strip().lower()
    if not _HEX_DIGEST.match(digest):
        raise BearerAuthConfigError(
            f"Bearer token hash in {KEYRING_SERVICE} / {HASH_USERNAME} is not a "
            f"64-character SHA-256 hex digest; refusing to start."
        )
    return digest


def load_expected_digest() -> str:
    """Read and validate the stored digest from the OS keyring."""
    import keyring

    return _validate_digest(keyring.get_password(KEYRING_SERVICE, HASH_USERNAME))


def _presented_token(scope: dict[str, Any]) -> str | None:
    """The bearer token from the request, or None if absent or malformed.

    More than one Authorization header is treated as malformed rather than
    picking one, so a proxy and a client cannot disagree about which counted.
    """
    values = [v for k, v in scope.get("headers", []) if k.lower() == b"authorization"]
    if len(values) != 1:
        return None
    try:
        raw = values[0].decode("latin-1").strip()
    except Exception:
        return None
    scheme, _, token = raw.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token or " " in token:
        return None
    if len(token) > _MAX_TOKEN_LENGTH:
        return None
    return token


class BearerAuthMiddleware:
    """Pure ASGI middleware: static bearer token OR OAuth 2.1 access token."""

    _OAUTH_PASSTHROUGH_ROUTES: frozenset[tuple[str, str]] = frozenset(
        {
            ("GET", "/.well-known/oauth-protected-resource"),
            ("GET", "/.well-known/oauth-protected-resource/mcp"),
            ("GET", "/.well-known/oauth-authorization-server"),
            ("POST", "/oauth/register"),
            ("GET", "/oauth/authorize"),
            ("POST", "/oauth/authorize"),
            ("POST", "/oauth/token"),
        }
    )

    def __init__(
        self,
        app: Callable,
        expected_digest: str,
        oauth_server: OAuthServer | None = None,
    ) -> None:
        self.app = app
        self._expected = _validate_digest(expected_digest).encode("ascii")
        self.oauth_server = oauth_server

    def _authenticate(self, scope: dict[str, Any]) -> AuthPrincipal | None:
        token = _presented_token(scope)
        # Always compute static SHA-256 comparison so work does not short-circuit on absence.
        presented = hash_token(token if token is not None else "").encode("ascii")
        static_match = hmac.compare_digest(presented, self._expected)
        if token is None:
            return None
        if static_match:
            return AuthPrincipal(kind="static_bearer", scopes=ALL_MONARCH_SCOPES, client_id=None)
        if self.oauth_server is not None and token.count(".") == 2:
            verified = self.oauth_server.verify_access_token(token)
            if verified is not None:
                return AuthPrincipal(
                    kind="oauth",
                    scopes=verified.scopes,
                    client_id=verified.client_id,
                )
        return None

    def _www_authenticate_value(self) -> bytes:
        if self.oauth_server is not None:
            return (
                f'Bearer resource_metadata="{self.oauth_server.resource_metadata_url}"'.encode(
                    "ascii"
                )
            )
        return b'Bearer realm="monarch-mcp"'

    async def __call__(self, scope, receive, send) -> None:  # type: ignore[no-untyped-def]
        kind = scope.get("type")
        if kind not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        if kind == "http" and self.oauth_server is not None:
            path = scope.get("path", "")
            method = scope.get("method", "GET").upper()
            if (method, path) in self._OAUTH_PASSTHROUGH_ROUTES:
                await self.app(scope, receive, send)
                return

        principal = self._authenticate(scope)
        if principal is not None:
            state = scope.setdefault("state", {})
            state[_AUTH_ENFORCED_KEY] = True
            state[_SCOPE_STATE_KEY] = principal
            ctx_token = _CURRENT_PRINCIPAL.set(principal)
            try:
                await self.app(scope, receive, send)
            finally:
                _CURRENT_PRINCIPAL.reset(ctx_token)
            return

        if kind == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        body = json.dumps({"error": "unauthorized"}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"www-authenticate", self._www_authenticate_value()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def required_scope_for_tool(tool_name: str) -> str:
    """Return the minimum OAuth scope required to invoke ``tool_name``."""
    return "monarch:write" if tool_name in MUTATING_TOOLS else "monarch:read"


def _principal_from_context(context: Any) -> AuthPrincipal | None:
    if context is not None:
        try:
            req_ctx = context.request_context
            request = getattr(req_ctx, "request", None)
            if request is not None:
                state = getattr(request, "state", None)
                principal = getattr(state, _SCOPE_STATE_KEY, None)
                if isinstance(principal, AuthPrincipal):
                    return principal
        except Exception:
            pass
    return _CURRENT_PRINCIPAL.get()


def _install_scope_guard(mcp: Any) -> None:
    """Wrap ``mcp._tool_manager.call_tool`` to enforce per-request OAuth scopes."""
    tool_manager = getattr(mcp, "_tool_manager", None)
    if tool_manager is None:
        return
    if getattr(tool_manager.call_tool, "_monarch_scope_guarded", False):
        return

    original_call_tool = tool_manager.call_tool

    async def _scoped_call_tool(
        name: str,
        arguments: dict[str, Any],
        context: Any = None,
        convert_result: bool = False,
    ) -> Any:
        from mcp.server.fastmcp.exceptions import ToolError

        principal = _principal_from_context(context)
        auth_enforced = False
        if context is not None:
            try:
                request = getattr(context.request_context, "request", None)
                state = getattr(request, "state", None)
                auth_enforced = bool(getattr(state, _AUTH_ENFORCED_KEY, False))
            except Exception:
                auth_enforced = False

        if principal is None:
            if auth_enforced:
                raise ToolError("Unauthenticated request.")
        else:
            needed = required_scope_for_tool(name)
            if needed not in principal.scopes:
                raise ToolError(
                    f"Insufficient scope: this token does not have '{needed}' "
                    f"(required for '{name}')."
                )

        return await original_call_tool(
            name, arguments, context=context, convert_result=convert_result
        )

    _scoped_call_tool._monarch_scope_guarded = True  # type: ignore[attr-defined]
    tool_manager.call_tool = _scoped_call_tool


def install(
    mcp: Any,
    expected_digest: str | None = None,
    oauth_server: OAuthServer | None = None,
) -> None:
    """Wrap ``mcp.streamable_http_app`` so every app it builds is gated.

    ``expected_digest`` defaults to the keyring value and is validated now,
    so a missing or bad digest stops startup here. When ``oauth_server`` is
    provided, its OAuth 2.1 routes are mounted and server-side scope
    enforcement is enabled on tool calls.
    """
    digest = _validate_digest(
        expected_digest if expected_digest is not None else load_expected_digest()
    )
    _install_scope_guard(mcp)
    build = mcp.streamable_http_app

    def _gated_streamable_http_app(*args, **kwargs):  # type: ignore[no-untyped-def]
        http_app = build(*args, **kwargs)
        if oauth_server is not None:
            for route in reversed(oauth_server.routes()):
                http_app.routes.insert(0, route)
        # Starlette inserts at the outermost user position, so this runs before
        # routing and before the transport's own Host/Origin checks.
        http_app.add_middleware(
            BearerAuthMiddleware,
            expected_digest=digest,
            oauth_server=oauth_server,
        )
        return http_app

    mcp.streamable_http_app = _gated_streamable_http_app


def mint(copy: Callable[[str], None] | None = None) -> None:
    """Create a new token, store its digest and a local copy, hand the token to ``copy``.

    Replaces any previous token. Nothing secret is printed or returned; the
    default ``copy`` puts the token on the Windows clipboard via clip.exe.
    """
    import secrets

    import keyring

    token = secrets.token_urlsafe(32)  # 256 bits
    if copy is None:
        import subprocess

        def copy(value: str) -> None:
            subprocess.run(["clip.exe"], input=value.encode("ascii"), check=True)

    copy(token)
    keyring.set_password(KEYRING_SERVICE, HASH_USERNAME, hash_token(token))
    keyring.set_password(KEYRING_SERVICE, LOCAL_TOKEN_USERNAME, token)


if __name__ == "__main__":
    import sys

    if sys.argv[1:] != ["mint"]:
        raise SystemExit("usage: python -m monarch_mcp_server.bearer_auth mint")
    mint()
    print(
        "New bearer token copied to the clipboard. Its SHA-256 hash and a local copy "
        f"are stored in Windows Credential Manager ({KEYRING_SERVICE}). "
        "Save the token in your password manager now, then restart MonarchMCPServer."
    )
