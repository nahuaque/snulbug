"""Exercise generated bundles through the live ASGI policy boundary."""

import json

import pytest
from test_proxy import make_oauth_token, run_asgi, write_hs256_jwks

from snulbug import MemoryStateStore, create_mcp_share, create_proxy_application, load_record_log, replay_record_log
from snulbug.config import load_mcp_proxy_config
from snulbug.proxy import ReverseProxyApp, _json_response


@pytest.fixture
def upstream(monkeypatch):
    calls = []

    def forward(self, scope, body):
        message = json.loads(body)
        calls.append(message["method"])
        result = {"tools": []} if message["method"] == "tools/list" else {"content": []}
        return _json_response({"jsonrpc": "2.0", "id": message["id"], "result": result})

    monkeypatch.setattr(ReverseProxyApp, "_forward", forward)
    return calls


def rpc(app, headers, method="tools/list", params=None):
    return run_asgi(
        app,
        headers=[(key.lower().encode(), value.encode()) for key, value in headers.items()],
        body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode(),
    )[0]["status"]


@pytest.mark.parametrize("provider", ["generic", "cloudflare", "tailscale"])
def test_generated_share_auth_and_bootstrap_lease(tmp_path, monkeypatch, upstream, provider):
    oauth = provider != "generic"
    opts = (
        {
            f"{provider}_profile": "oauth-resource",
            "auth_issuer": "https://issuer.example.test",
            "auth_jwks_url": "https://issuer.example.test/jwks",
        }
        if oauth
        else {}
    )
    create_mcp_share(tmp_path, provider=provider, public_url="https://mcp.example.test/mcp", **opts)
    config = load_mcp_proxy_config(tmp_path / "snulbug.toml")
    headers = json.loads((tmp_path / "mcp-client.json").read_text())["mcpServers"]["snulbug-share"]["headers"]
    if oauth:
        assert headers["Authorization"] == "Bearer ${SNULBUG_ACCESS_TOKEN}"
        keys, secret = write_hs256_jwks(tmp_path)
        monkeypatch.setattr("snulbug.mcp_auth._fetch_remote_jwks", lambda *a, **kw: json.loads(keys.read_text()))
        headers["Authorization"] = "Bearer " + make_oauth_token(secret, scopes=["mcp:connect"])
    store = MemoryStateStore()
    log = tmp_path / "test.jsonl"
    app = create_proxy_application(
        config["upstream"],
        config["policy"],
        state_store=store,
        lease_file=config["lease_file"],
        lease_required=True,
        auth_config=config["auth"],
        record_out=log,
    )
    assert rpc(app, {}) == 401
    assert rpc(app, headers) == 200
    assert rpc(app, headers, "tools/call", {"name": "safe_read_file", "arguments": {"path": "README.md"}}) == 200
    assert rpc(app, headers, "tools/call", {"name": "not_listed"}) == 403
    assert upstream == ["tools/list", "tools/call"]
    record = load_record_log(log)[2]
    assert record["context"]["lease"]["capabilities"] == ["project_readonly"]
    assert record["result"]["decision"]["key"].startswith("sha256:")
    assert any(k.startswith("rate_limit:sha256:") for k in store._items)
    for value in headers.values():
        credential = value.removeprefix("Bearer ")
        assert credential not in log.read_text()
        assert all(credential not in k for k in store._items)


def test_contract_is_available_to_lua_and_replay(tmp_path, upstream):
    policy = tmp_path / "policy.lua"
    policy.write_text("""
        return function(request)
          return share.require_contract_bound() or share.require_contract_key_id("review")
            or decision.allow("bound", {digest=share.contract_digest()})
        end
    """)
    log = tmp_path / "records.jsonl"
    contract = {"binding_digest": "sha256:fixture", "snulbug_signature": {"key_id": "review"}, "private": "omit"}
    for binding, status in [(None, 403), (contract, 200)]:
        app = create_proxy_application("http://localhost", policy, share_contract=binding, record_out=log)
        assert rpc(app, {}) == status
    record = load_record_log(log)[1]
    assert record["context"]["share"] == record["metadata"]["share"]
    assert "private" not in record["context"]["share"]
    assert replay_record_log(log)["ok"]
    assert upstream == ["tools/list"]
