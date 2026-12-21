"""Bearer-token gate on the streamable HTTP transport (local addition)."""

import pytest
from starlette.testclient import TestClient

from monarch_mcp_server import app, bearer_auth
from tests.test_transport import (  # noqa: F401  (isolate_transport is an autouse fixture)
    HEADERS,
    INITIALIZE,
    build_http_app,
    isolate_transport,
    live_sessions,
    rpc_result,
)

TOKEN = "test-token-" + "x" * 40
DIGEST = bearer_auth.hash_token(TOKEN)
AUTH = {"Authorization": f"Bearer {TOKEN}"}
LIST_TOOLS = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}


@pytest.fixture
def gated_client(monkeypatch, isolate_transport):
    # Restore the unwrapped builder after the test so other modules see upstream's.
    monkeypatch.setattr(app.mcp, "streamable_http_app", app.mcp.streamable_http_app)
    bearer_auth.install(app.mcp, expected_digest=DIGEST)
    app.main(["--transport", "http", "--host", "127.0.0.1"])
    with TestClient(
        build_http_app(isolate_transport), base_url="http://127.0.0.1:8842"
    ) as client:
        yield client


def assert_unauthorized(response):
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")
    assert response.json() == {"error": "unauthorized"}
    assert "mcp-session-id" not in response.headers


def initialize(client, headers):
    response = client.post("/mcp", headers={**HEADERS, **headers}, json=INITIALIZE)
    return response


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer wrong-token"},
        {"Authorization": f"Bearer {TOKEN}x"},
        {"Authorization": f"Basic {TOKEN}"},
        {"Authorization": TOKEN},
        {"Authorization": "Bearer "},
        {"Authorization": f"Bearer {TOKEN} extra"},
    ],
    ids=["missing", "wrong", "suffix", "basic", "no-scheme", "empty", "extra-part"],
)
def test_rejected_without_valid_token(gated_client, mock_monarch_client, headers):
    assert_unauthorized(initialize(gated_client, headers))
    assert_unauthorized(
        gated_client.post("/mcp", headers={**HEADERS, **headers}, json=LIST_TOOLS)
    )
    assert not live_sessions()
    mock_monarch_client.get_accounts.assert_not_awaited()


def test_duplicate_authorization_headers_rejected(gated_client):
    response = gated_client.post(
        "/mcp",
        headers=[
            ("Accept", HEADERS["Accept"]),
            ("Authorization", f"Bearer {TOKEN}"),
            ("Authorization", "Bearer other"),
        ],
        json=INITIALIZE,
    )
    assert_unauthorized(response)
    assert not live_sessions()


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_other_methods_rejected(gated_client, method):
    assert_unauthorized(gated_client.request(method, "/mcp", headers=HEADERS))


@pytest.mark.parametrize("path", ["/", "/mcp/", "/health", "/status"])
def test_every_path_gated(gated_client, path):
    # 401 rather than 404: nothing behind the app is reachable without a token.
    assert_unauthorized(gated_client.get(path))


def test_correct_token_lists_and_calls_tools(gated_client, mock_monarch_client):
    response = initialize(gated_client, AUTH)
    assert rpc_result(response)["serverInfo"]["name"] == "Monarch Money MCP Server"
    headers = {**HEADERS, **AUTH, "Mcp-Session-Id": response.headers["mcp-session-id"]}
    initialized = gated_client.post(
        "/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    assert initialized.status_code == 202

    listed = rpc_result(gated_client.post("/mcp", headers=headers, json=LIST_TOOLS))
    names = {tool["name"] for tool in listed["tools"]}
    import asyncio

    registered = {tool.name for tool in asyncio.run(app.mcp.list_tools())}
    assert names == registered
    assert "get_accounts" in names

    called = rpc_result(
        gated_client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_accounts", "arguments": {}},
            },
        )
    )
    assert not called.get("isError")
    assert "Checking Account" in called["content"][0]["text"]
    mock_monarch_client.get_accounts.assert_awaited_once()

    # A session id alone is not enough: the token is checked on every request.
    no_token = {k: v for k, v in headers.items() if k != "Authorization"}
    assert_unauthorized(gated_client.post("/mcp", headers=no_token, json=LIST_TOOLS))
    assert gated_client.delete("/mcp", headers=headers).status_code == 200


def test_scheme_is_case_insensitive(gated_client):
    response = initialize(gated_client, {"Authorization": f"bearer {TOKEN}"})
    assert response.status_code == 200


def test_host_check_still_applies(gated_client):
    response = gated_client.post(
        "/mcp", headers={**HEADERS, **AUTH, "Host": "evil.example"}, json=INITIALIZE
    )
    assert response.status_code == 421


class TestStartupFailsClosed:
    def test_missing_digest(self, monkeypatch):
        import keyring

        monkeypatch.setattr(keyring, "get_password", lambda service, user: None)
        monkeypatch.setattr(app.mcp, "streamable_http_app", app.mcp.streamable_http_app)
        with pytest.raises(bearer_auth.BearerAuthConfigError):
            bearer_auth.install(app.mcp)

    @pytest.mark.parametrize("value", ["", "abc", "z" * 64, DIGEST + "0"])
    def test_malformed_digest(self, monkeypatch, value):
        import keyring

        monkeypatch.setattr(keyring, "get_password", lambda service, user: value)
        monkeypatch.setattr(app.mcp, "streamable_http_app", app.mcp.streamable_http_app)
        with pytest.raises(bearer_auth.BearerAuthConfigError):
            bearer_auth.install(app.mcp)

    def test_reads_digest_from_keyring(self, monkeypatch):
        import keyring

        seen = []

        def fake_get(service, user):
            seen.append((service, user))
            return DIGEST.upper()

        monkeypatch.setattr(keyring, "get_password", fake_get)
        monkeypatch.setattr(app.mcp, "streamable_http_app", app.mcp.streamable_http_app)
        bearer_auth.install(app.mcp)
        assert seen == [(bearer_auth.KEYRING_SERVICE, bearer_auth.HASH_USERNAME)]


def test_mint_stores_digest_and_local_copy(monkeypatch):
    import keyring

    store = {}
    monkeypatch.setattr(
        keyring, "set_password", lambda service, user, value: store.__setitem__((service, user), value)
    )
    copied = []
    bearer_auth.mint(copy=copied.append)
    (token,) = copied
    assert len(token) >= 43  # 32 random bytes, urlsafe base64
    service = bearer_auth.KEYRING_SERVICE
    assert store[(service, bearer_auth.LOCAL_TOKEN_USERNAME)] == token
    assert store[(service, bearer_auth.HASH_USERNAME)] == bearer_auth.hash_token(token)
    # The stored digest is accepted by the gate.
    bearer_auth.BearerAuthMiddleware(lambda *a: None, store[(service, bearer_auth.HASH_USERNAME)])


def test_errors_do_not_contain_token_or_digest(monkeypatch):
    import keyring

    monkeypatch.setattr(keyring, "get_password", lambda service, user: TOKEN)
    with pytest.raises(bearer_auth.BearerAuthConfigError) as exc:
        bearer_auth.load_expected_digest()
    assert TOKEN not in str(exc.value)
