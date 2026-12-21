"""Comprehensive unit tests for dual auth (static bearer + OAuth 2.1) (local addition)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from monarch_mcp_server import app, bearer_auth
from monarch_mcp_server.oauth import (
    OAuthServer,
    StaticOAuthClient,
    _b64url_encode,
    _sha256_hex,
    load_or_create_signing_key,
    load_public_url,
    load_static_client,
)
from tests.test_transport import (  # noqa: F401  (isolate_transport is an autouse fixture)
    HEADERS,
    INITIALIZE,
    build_http_app,
    isolate_transport,
    live_sessions,
    rpc_result,
)

STATIC_TOKEN = "static-bearer-token-" + "a" * 40
STATIC_DIGEST = bearer_auth.hash_token(STATIC_TOKEN)
TEST_PUBLIC_URL = "https://finance.example.com"
TEST_HOST = "finance.example.com"
TEST_RESOURCE = f"{TEST_PUBLIC_URL}/mcp"
TEST_SIGNING_KEY = "unit-test-oauth-signing-key-at-least-32-chars-long-0123456789"


def _make_pkce_pair() -> tuple[str, str]:
    verifier = "test-pkce-code-verifier-with-sufficient-entropy-0123456789abcdef"
    challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def _extract_csrf(html_body: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_body)
    assert match is not None, f"CSRF token not found in HTML: {html_body[:300]}"
    return match.group(1)


def _extract_default_checked_scopes(html_body: str) -> list[str]:
    return re.findall(r'<input type="checkbox" name="scope" value="([^"]+)" checked>', html_body)


def _mcp_headers(token: str, session_id: str | None = None) -> dict[str, str]:
    headers = {
        **HEADERS,
        "Authorization": f"Bearer {token}",
        "Host": TEST_HOST,
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    return headers


def _init_session(client: TestClient, token: str) -> str:
    resp = client.post("/mcp", headers=_mcp_headers(token), json=INITIALIZE)
    assert resp.status_code == 200, resp.text
    sid = resp.headers["mcp-session-id"]
    init_notif = client.post(
        "/mcp",
        headers=_mcp_headers(token, sid),
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert init_notif.status_code == 202
    return sid


def _call_tool(client: TestClient, token: str, session_id: str, name: str, arguments: dict) -> dict:
    resp = client.post(
        "/mcp",
        headers=_mcp_headers(token, session_id),
        json={
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200, resp.text
    return rpc_result(resp)


def _make_client(
    monkeypatch,
    isolate_transport,
    oauth_server: OAuthServer,
) -> TestClient:
    monkeypatch.setattr(app.mcp, "streamable_http_app", app.mcp.streamable_http_app)
    bearer_auth.install(app.mcp, expected_digest=STATIC_DIGEST, oauth_server=oauth_server)
    app.main(["--transport", "http", "--host", "127.0.0.1", "--allowed-host", TEST_HOST])
    return TestClient(build_http_app(isolate_transport), base_url=f"http://{TEST_HOST}")


def _complete_authorize_flow(
    client: TestClient,
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    scope: str | None = None,
    approve_scopes: list[str] | None = None,
    state: str = "state-123",
    resource: str | None = TEST_RESOURCE,
) -> tuple[str, str]:
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    if scope is not None:
        params["scope"] = scope
    if resource is not None:
        params["resource"] = resource

    r_get = client.get("/oauth/authorize", params=params, follow_redirects=False)
    assert r_get.status_code == 200
    csrf = _extract_csrf(r_get.text)
    selected = (
        approve_scopes
        if approve_scopes is not None
        else _extract_default_checked_scopes(r_get.text)
    )
    r_post = client.post(
        "/oauth/authorize",
        data={"csrf_token": csrf, "decision": "approve", "scope": selected},
        follow_redirects=False,
    )
    assert r_post.status_code == 302
    loc = urlparse(r_post.headers["location"])
    qs = parse_qs(loc.query)
    assert qs["state"] == [state]
    return qs["code"][0], r_get.text


def test_discovery_metadata_www_authenticate_and_static_bearer(
    monkeypatch, isolate_transport, mock_monarch_client, tmp_path: Path
) -> None:
    oauth = OAuthServer(
        public_url=TEST_PUBLIC_URL,
        signing_key=TEST_SIGNING_KEY,
        store_path=tmp_path / "oauth_store.json",
    )
    with _make_client(monkeypatch, isolate_transport, oauth) as client:
        # Both RFC 9728 protected resource metadata paths
        for path in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ):
            r = client.get(path)
            assert r.status_code == 200
            body = r.json()
            assert body["resource"] == TEST_RESOURCE
            assert body["authorization_servers"] == [TEST_PUBLIC_URL]
            assert body["scopes_supported"] == ["monarch:read", "monarch:write"]
            assert body["bearer_methods_supported"] == ["header"]

        # RFC 8414 authorization server metadata
        r_as = client.get("/.well-known/oauth-authorization-server")
        assert r_as.status_code == 200
        as_meta = r_as.json()
        assert as_meta["issuer"] == TEST_PUBLIC_URL
        assert as_meta["authorization_endpoint"] == f"{TEST_PUBLIC_URL}/oauth/authorize"
        assert as_meta["token_endpoint"] == f"{TEST_PUBLIC_URL}/oauth/token"
        assert as_meta["registration_endpoint"] == f"{TEST_PUBLIC_URL}/oauth/register"
        assert as_meta["code_challenge_methods_supported"] == ["S256"]
        assert as_meta["scopes_supported"] == ["monarch:read", "monarch:write"]

        # Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate resource_metadata
        r_401 = client.post("/mcp", headers=HEADERS, json=INITIALIZE)
        assert r_401.status_code == 401
        assert r_401.json() == {"error": "unauthorized"}
        assert r_401.headers["www-authenticate"] == (
            f'Bearer resource_metadata="{TEST_PUBLIC_URL}/.well-known/oauth-protected-resource"'
        )
        assert "mcp-session-id" not in r_401.headers

        # Non-exempt paths remain gated
        for path in ("/", "/health", "/mcp/", "/status"):
            r_gated = client.get(path)
            assert r_gated.status_code == 401

        # Existing static bearer token still works for both read AND write tools
        sid = _init_session(client, STATIC_TOKEN)
        read_res = _call_tool(client, STATIC_TOKEN, sid, "get_accounts", {})
        assert not read_res.get("isError")
        mock_monarch_client.get_accounts.assert_awaited_once()

        write_res = _call_tool(
            client,
            STATIC_TOKEN,
            sid,
            "update_transaction_notes",
            {"transaction_id": "txn-1", "notes": "hello"},
        )
        assert not write_res.get("isError")
        mock_monarch_client.update_transaction.assert_awaited_once()


def test_default_consent_is_read_only_and_blocks_write_tools(
    monkeypatch, isolate_transport, mock_monarch_client, tmp_path: Path
) -> None:
    store_path = tmp_path / "oauth_store.json"
    oauth = OAuthServer(
        public_url=TEST_PUBLIC_URL,
        signing_key=TEST_SIGNING_KEY,
        store_path=store_path,
    )
    with _make_client(monkeypatch, isolate_transport, oauth) as client:
        redirect_uri = "https://oauth-redirect.googleusercontent.com/callback"
        r_reg = client.post(
            "/oauth/register",
            json={
                "client_name": "Gemini Web",
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "none",
            },
        )
        assert r_reg.status_code == 201
        client_id = r_reg.json()["client_id"]

        # Registering a client alone grants nothing
        assert client.post("/mcp", headers=_mcp_headers(client_id), json=INITIALIZE).status_code == 401

        # Even if client omits scope or asks for both, default checked checkbox is ONLY monarch:read
        verifier, challenge = _make_pkce_pair()
        code, consent_html = _complete_authorize_flow(
            client,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=challenge,
            scope="monarch:read monarch:write",
            approve_scopes=None,  # submit default-checked checkboxes
        )
        assert "Approve Monarch MCP" in consent_html
        assert _extract_default_checked_scopes(consent_html) == ["monarch:read"]

        # Token exchange
        r_tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
                "resource": TEST_RESOURCE,
            },
        )
        assert r_tok.status_code == 200
        tok = r_tok.json()
        assert tok["scope"] == "monarch:read"
        access_token = tok["access_token"]
        refresh_1 = tok["refresh_token"]

        # Auth code is single-use
        r_replay = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert r_replay.status_code == 400
        assert r_replay.json()["error"] == "invalid_grant"

        # Persisted store never contains plaintext refresh token, only SHA-256 hash
        raw_store = store_path.read_text(encoding="utf-8")
        assert refresh_1 not in raw_store
        assert _sha256_hex(refresh_1) in raw_store

        # Read tool succeeds
        sid = _init_session(client, access_token)
        read_res = _call_tool(client, access_token, sid, "get_accounts", {})
        assert not read_res.get("isError")
        mock_monarch_client.get_accounts.assert_awaited_once()

        # Write tools are blocked server-side and underlying Monarch methods are NOT called
        for tool_name, args in (
            ("update_transaction_notes", {"transaction_id": "t1", "notes": "nope"}),
            ("delete_transaction", {"transaction_id": "t1"}),
            ("monarch_logout", {}),
        ):
            write_res = _call_tool(client, access_token, sid, tool_name, args)
            assert write_res.get("isError") is True
            assert "Insufficient scope" in write_res["content"][0]["text"]
            assert "monarch:write" in write_res["content"][0]["text"]
        mock_monarch_client.update_transaction.assert_not_awaited()
        mock_monarch_client.delete_transaction.assert_not_awaited()

        # Cannot escalate to monarch:write on refresh
        r_esc = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_1,
                "scope": "monarch:read monarch:write",
            },
        )
        assert r_esc.status_code == 400
        assert r_esc.json()["error"] == "invalid_scope"

        # Valid refresh rotates token
        r_ref = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_1,
            },
        )
        assert r_ref.status_code == 200
        refresh_2 = r_ref.json()["refresh_token"]
        access_2 = r_ref.json()["access_token"]
        assert refresh_2 != refresh_1
        assert r_ref.json()["scope"] == "monarch:read"

        # Reuse of old refresh_1 revokes the ENTIRE family (refresh_2 AND access_2)
        r_reuse = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_1,
            },
        )
        assert r_reuse.status_code == 400
        assert r_reuse.json()["error"] == "invalid_grant"

        r_ref2_after = client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_2,
            },
        )
        assert r_ref2_after.status_code == 400
        assert r_ref2_after.json()["error"] == "invalid_grant"

        # Access token in the revoked family is immediately rejected on /mcp
        r_revoked = client.post("/mcp", headers=_mcp_headers(access_2, sid), json=INITIALIZE)
        assert r_revoked.status_code == 401


def test_explicit_write_opt_in_allows_write_tools(
    monkeypatch, isolate_transport, mock_monarch_client, tmp_path: Path
) -> None:
    oauth = OAuthServer(
        public_url=TEST_PUBLIC_URL,
        signing_key=TEST_SIGNING_KEY,
        store_path=tmp_path / "oauth_store.json",
    )
    with _make_client(monkeypatch, isolate_transport, oauth) as client:
        redirect_uri = "https://oauth-redirect.googleusercontent.com/callback"
        client_id = client.post(
            "/oauth/register",
            json={"client_name": "Gemini Write", "redirect_uris": [redirect_uri]},
        ).json()["client_id"]

        verifier, challenge = _make_pkce_pair()
        code, _ = _complete_authorize_flow(
            client,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=challenge,
            scope=None,  # omitted scope still offers monarch:write as opt-in
            approve_scopes=["monarch:read", "monarch:write"],
        )
        r_tok = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert r_tok.status_code == 200
        assert r_tok.json()["scope"] == "monarch:read monarch:write"
        access_token = r_tok.json()["access_token"]

        sid = _init_session(client, access_token)
        res = _call_tool(
            client,
            access_token,
            sid,
            "update_transaction_notes",
            {"transaction_id": "txn-1", "notes": "approved"},
        )
        assert not res.get("isError")
        mock_monarch_client.update_transaction.assert_awaited_once()


def test_expired_wrong_audience_and_rotated_key_rejected(
    monkeypatch, isolate_transport, tmp_path: Path
) -> None:
    oauth = OAuthServer(
        public_url=TEST_PUBLIC_URL,
        signing_key=TEST_SIGNING_KEY,
        store_path=tmp_path / "oauth_store.json",
    )

    def _forge_jwt(payload: dict, key: str = TEST_SIGNING_KEY) -> str:
        header_b64 = _b64url_encode(b'{"alg":"HS256","typ":"JWT"}')
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        sig = hmac.new(key.encode("utf-8"), f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
        return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"

    now = int(time.time())
    base = {
        "iss": TEST_PUBLIC_URL,
        "sub": "owner",
        "aud": TEST_RESOURCE,
        "client_id": "dcr_test",
        "scope": "monarch:read",
        "fam": "fam-1",
        "jti": "jti-1",
        "iat": now - 10,
        "exp": now + 300,
    }
    expired_tok = _forge_jwt({**base, "exp": now - 5})
    wrong_aud_tok = _forge_jwt({**base, "aud": "https://other.example.com/mcp"})
    wrong_iss_tok = _forge_jwt({**base, "iss": "https://other.example.com"})
    wrong_key_tok = _forge_jwt(base, key="different-signing-key-after-instant-revocation-0123456")

    with _make_client(monkeypatch, isolate_transport, oauth) as client:
        for bad_tok in (expired_tok, wrong_aud_tok, wrong_iss_tok, wrong_key_tok):
            assert client.post("/mcp", headers=_mcp_headers(bad_tok), json=INITIALIZE).status_code == 401
        # Static bearer unaffected by OAuth key rotation
        assert client.post("/mcp", headers=_mcp_headers(STATIC_TOKEN), json=INITIALIZE).status_code == 200


def test_consent_csrf_and_csp_and_deny(monkeypatch, isolate_transport, tmp_path: Path) -> None:
    oauth = OAuthServer(
        public_url=TEST_PUBLIC_URL,
        signing_key=TEST_SIGNING_KEY,
        store_path=tmp_path / "oauth_store.json",
    )
    with _make_client(monkeypatch, isolate_transport, oauth) as client:
        redirect_uri = "https://oauth-redirect.googleusercontent.com/callback"
        client_id = client.post(
            "/oauth/register",
            json={"client_name": "Gemini", "redirect_uris": [redirect_uri]},
        ).json()["client_id"]
        _, challenge = _make_pkce_pair()

        r_get = client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "s1",
            },
        )
        assert r_get.status_code == 200
        assert r_get.headers["x-frame-options"] == "DENY"
        assert "form-action" not in r_get.headers["content-security-policy"]
        csrf = _extract_csrf(r_get.text)

        # Invalid CSRF rejected
        r_bad_csrf = client.post(
            "/oauth/authorize",
            data={"csrf_token": "forged", "decision": "approve", "scope": ["monarch:read"]},
        )
        assert r_bad_csrf.status_code == 400

        # Deny redirects with access_denied and consumes CSRF
        r_deny = client.post(
            "/oauth/authorize",
            data={"csrf_token": csrf, "decision": "deny", "scope": ["monarch:read"]},
            follow_redirects=False,
        )
        assert r_deny.status_code == 302
        qs = parse_qs(urlparse(r_deny.headers["location"]).query)
        assert qs["error"] == ["access_denied"]
        assert qs["state"] == ["s1"]

        # Replaying consumed CSRF fails
        r_replay = client.post(
            "/oauth/authorize",
            data={"csrf_token": csrf, "decision": "approve", "scope": ["monarch:read"]},
        )
        assert r_replay.status_code == 400


def test_static_client_fallback_and_dcr_limits(
    monkeypatch, isolate_transport, tmp_path: Path
) -> None:
    static_secret = "static-oauth-client-secret-0123456789"
    static = StaticOAuthClient(
        client_id="static-gemini",
        client_secret_hash=_sha256_hex(static_secret),
        client_name="Static Gemini Client",
        redirect_uris=("https://oauth-redirect.googleusercontent.com/callback",),
    )
    oauth = OAuthServer(
        public_url=TEST_PUBLIC_URL,
        signing_key=TEST_SIGNING_KEY,
        store_path=tmp_path / "oauth_store.json",
        static_client=static,
        dcr_max_clients=2,
        dcr_rate_limit_count=3,
    )
    with _make_client(monkeypatch, isolate_transport, oauth) as client:
        # Static client works with client_secret_basic
        verifier, challenge = _make_pkce_pair()
        code, _ = _complete_authorize_flow(
            client,
            client_id="static-gemini",
            redirect_uri="https://oauth-redirect.googleusercontent.com/callback",
            code_challenge=challenge,
        )
        basic = base64.b64encode(f"static-gemini:{static_secret}".encode("utf-8")).decode("ascii")
        r_tok = client.post(
            "/oauth/token",
            headers={"Authorization": f"Basic {basic}"},
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/callback",
                "code_verifier": verifier,
            },
        )
        assert r_tok.status_code == 200
        assert r_tok.json()["scope"] == "monarch:read"

        # DCR client cap enforced at 2
        for i in range(2):
            r = client.post(
                "/oauth/register",
                json={"client_name": f"c{i}", "redirect_uris": ["https://client.example.com/cb"]},
            )
            assert r.status_code == 201
        r_cap = client.post(
            "/oauth/register",
            json={"client_name": "c3", "redirect_uris": ["https://client.example.com/cb"]},
        )
        assert r_cap.status_code == 429


def test_dcr_rate_limit(monkeypatch, isolate_transport, tmp_path: Path) -> None:
    oauth_rl = OAuthServer(
        public_url=TEST_PUBLIC_URL,
        signing_key=TEST_SIGNING_KEY,
        store_path=tmp_path / "oauth_store_rl.json",
        dcr_max_clients=10,
        dcr_rate_limit_count=2,
    )
    with _make_client(monkeypatch, isolate_transport, oauth_rl) as client:
        for i in range(2):
            assert (
                client.post(
                    "/oauth/register",
                    json={"redirect_uris": [f"https://client{i}.example.com/cb"]},
                ).status_code
                == 201
            )
        assert (
            client.post(
                "/oauth/register",
                json={"redirect_uris": ["https://client3.example.com/cb"]},
            ).status_code
            == 429
        )


def test_config_loaders(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("MONARCH_MCP_PUBLIC_URL", raising=False)
    monkeypatch.delenv("MONARCH_MCP_OAUTH_SIGNING_KEY", raising=False)
    monkeypatch.delenv("MONARCH_MCP_OAUTH_CLIENT_ID", raising=False)

    assert load_public_url(tmp_path / "missing.txt") is None
    pub = tmp_path / "public_url.txt"
    pub.write_text("# comment\nhttps://finance.example.com/\n", encoding="utf-8")
    assert load_public_url(pub) == "https://finance.example.com"

    key_file = tmp_path / "oauth_signing_key.txt"
    k1 = load_or_create_signing_key(key_file)
    assert len(k1) >= 32
    assert load_or_create_signing_key(key_file) == k1

    assert load_static_client(tmp_path / "missing_static.json") is None
    static_file = tmp_path / "oauth_static_client.json"
    static_file.write_text(
        json.dumps(
            {
                "client_id": "cid-1",
                "client_secret": "sec-1",
                "redirect_uris": ["https://client.example.com/cb"],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_static_client(static_file)
    assert loaded is not None
    assert loaded.client_id == "cid-1"
    assert loaded.client_secret_hash == _sha256_hex("sec-1")
