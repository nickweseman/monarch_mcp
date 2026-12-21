"""Bearer-token gate for the streamable HTTP transport (local addition).

Not part of upstream. Upstream's HTTP transport validates Host/Origin only and
does not authenticate callers, so anything that can reach the port can call
every tool. This module puts a bearer-token check in front of the whole HTTP
app: every request on every path must carry ``Authorization: Bearer <token>``
or it is answered with 401 before it reaches the MCP session manager, so no
session is created and no tool runs.

Only the SHA-256 hex digest of the token is read by the server. The token is
expected to be high entropy (32 random bytes), which is why a plain SHA-256 is
enough here and a slow KDF would add nothing. The comparison is constant time.
Neither the token nor the digest is ever logged.

Activation is explicit: call :func:`install` before ``app.main()``. stdio is
unaffected. If the digest cannot be loaded, :func:`install` raises, so the
server refuses to start rather than running ungated.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Callable

KEYRING_SERVICE = "monarch-mcp"
HASH_USERNAME = "bearer_sha256"
LOCAL_TOKEN_USERNAME = "bearer_token_local"

_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_MAX_TOKEN_LENGTH = 1024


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
    """Pure ASGI middleware: reject any HTTP/WebSocket request without the token."""

    def __init__(self, app: Callable, expected_digest: str) -> None:
        self.app = app
        self._expected = _validate_digest(expected_digest).encode("ascii")

    def _authorized(self, scope: dict[str, Any]) -> bool:
        token = _presented_token(scope)
        # Hash even when absent so the work done does not depend on the input.
        presented = hash_token(token if token is not None else "").encode("ascii")
        match = hmac.compare_digest(presented, self._expected)
        return token is not None and match

    async def __call__(self, scope, receive, send) -> None:  # type: ignore[no-untyped-def]
        kind = scope.get("type")
        if kind not in ("http", "websocket") or self._authorized(scope):
            await self.app(scope, receive, send)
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
                    (b"www-authenticate", b'Bearer realm="monarch-mcp"'),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def install(mcp: Any, expected_digest: str | None = None) -> None:
    """Wrap ``mcp.streamable_http_app`` so every app it builds is gated.

    ``expected_digest`` defaults to the keyring value and is validated now,
    so a missing or bad digest stops startup here.
    """
    digest = _validate_digest(
        expected_digest if expected_digest is not None else load_expected_digest()
    )
    build = mcp.streamable_http_app

    def _gated_streamable_http_app(*args, **kwargs):  # type: ignore[no-untyped-def]
        http_app = build(*args, **kwargs)
        # Starlette inserts at the outermost user position, so this runs before
        # routing and before the transport's own Host/Origin checks.
        http_app.add_middleware(BearerAuthMiddleware, expected_digest=digest)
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
