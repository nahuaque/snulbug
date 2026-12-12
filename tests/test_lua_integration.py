"""Exercise generated bundles through the live ASGI policy boundary."""

import json

import pytest
from test_proxy import make_oauth_token, run_asgi, write_hs256_jwks

from snulbug import (
    LuaConfig,
    LuaDecisionError,
    LuaMiddleware,
    MemoryStateStore,
    copy_builtin_preset,
    create_mcp_share,
    create_proxy_application,
    list_builtin_presets,
    load_record_log,
    replay_record_log,
    simulate_policy,
)
from snulbug.bundle import load_bundle
from snulbug.config import load_mcp_proxy_config
from snulbug.impact import analyze_mcp_impact
from snulbug.learn import learn_mcp_policy
from snulbug.proxy import ProxyRecorderMiddleware, ReverseProxyApp, _json_response, _with_policy_context
from snulbug.recorder import record_audit_event, recorded_policy_result
from snulbug.runtime import compile_lua_script, parse_policy_body
from snulbug.schema_policy import SchemaPolicyConfig, observe_mcp_tool_schemas
from snulbug.state import SnapshotStateStore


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


@pytest.mark.parametrize("ascii_only", [True, False])
def test_policy_body_is_decoded_before_lua_with_json_types(ascii_only):
    script = compile_lua_script("""
        return function(request, context, state)
          local args = mcp.call(request).args
          return decision.allow("types", {
            path = args.path, decoded = args.data, empty = mcp.json_type(args.data.empty),
            object = mcp.json_type(args.data.object), null = mcp.json_type(args.data.null),
            missing = mcp.json_type(args.absent), no_state = state == nil
          })
        end
    """)
    data = {"empty": [], "object": {}, "null": None}
    args = {"path": "docs/Grüße-\U0001f600.md", "data": data, "notes": "x" * 32768}
    body = json.dumps({"method": "tools/call", "params": {"name": "read", "arguments": args}}, ensure_ascii=ascii_only)
    result = script.decide({"body": body})
    assert result["context"] == {
        "path": args["path"],
        "decoded": data,
        "empty": "array",
        "object": "object",
        "null": "null",
        "missing": "nil",
        "no_state": True,
    }


@pytest.mark.parametrize("task,augmented", [({}, True), ([], False), (None, False)])
def test_only_json_objects_are_task_wrappers(task, augmented):
    script = compile_lua_script("""
        return function(request)
          return decision.allow("wrapper", {augmented = mcp.call(request).is_task_augmented})
        end
    """)
    body = json.dumps({"method": "tools/call", "params": {"name": "read", "task": task}})
    assert script.decide({"body": body})["context"]["augmented"] is augmented


def test_parsed_body_cache_tracks_rewrites():
    scope = {}
    first = parse_policy_body(b'{"id":1}', scope)
    assert parse_policy_body(b'{"id":1}', scope) is first
    assert parse_policy_body(b'{"id":2}', scope) == {"id": 2}
    assert parse_policy_body(b'{"id":', scope) is None


def test_task_support_reaches_policy_and_replay(tmp_path, upstream):
    store = MemoryStateStore()
    tool = {"name": "read", "inputSchema": {"type": "object"}, "execution": {"taskSupport": "required"}}
    observe_mcp_tool_schemas(
        _json_response({"result": {"tools": [tool]}}),
        request={"method": "tools/list"},
        config=SchemaPolicyConfig(enabled=True),
        tool_schema_store=store,
    )
    policy = tmp_path / "policy.lua"
    policy.write_text('return function() return decision.respond(200, mcp.task_support() or "missing") end')
    log = tmp_path / "records.jsonl"
    app = create_proxy_application(
        "http://localhost", policy, schema_validation=True, state_store=store, record_out=log
    )
    assert rpc(app, {}, "tools/call", {"name": "read"}) == 200
    assert load_record_log(log)[0]["result"]["decision"]["body"] == "required"
    assert replay_record_log(log)["ok"]
    assert not upstream


def test_learning_and_audit_follow_enforced_rate_limit(tmp_path, upstream, monkeypatch):
    policy = tmp_path / "policy.lua"
    policy.write_text('return function() return decision.rate_limit("session", 1, 60) end')
    log = tmp_path / "records.jsonl"
    app = create_proxy_application("http://localhost", policy, record_out=log)
    with monkeypatch.context() as clock:
        clock.setattr("snulbug.middleware.time.time", lambda: 1800)
        assert rpc(app, {}) == 200
        assert rpc(app, {}, "tools/call", {"name": "unseen"}) == 429
    assert upstream == ["tools/list"]
    allowed, denied = map(record_audit_event, load_record_log(log))
    assert allowed["decision"]["allowed"]
    assert denied["decision"]["allowed"] is False
    assert denied["decision"]["status"] == 429
    assert denied["decision"]["reason_code"] == "lua.rate_limit_exceeded"
    model = learn_mcp_policy(log, tmp_path / "learned")
    assert model["allowed_event_count"] == model["blocked_event_count"] == 1
    assert model["tools"] == []
    assert replay_record_log(log)["ok"]


def test_confirm_replay_compares_prompts_not_human_answers(tmp_path, upstream):
    policy = tmp_path / "policy.lua"
    policy.write_text('return function() return decision.confirm("Continue?") end')
    log = tmp_path / "records.jsonl"
    answers = iter([True, False])
    app = create_proxy_application(
        "http://localhost", policy, record_out=log, confirm_handler=lambda *_: {"approved": next(answers)}
    )
    assert rpc(app, {}) == 200
    assert rpc(app, {}) == 403
    assert upstream == ["tools/list"]
    assert [record_audit_event(r)["decision"]["allowed"] for r in load_record_log(log)] == [True, False]
    assert replay_record_log(log)["ok"]
    assert analyze_mcp_impact(log, policy=policy)["policy"]["unchanged"] == 2
    policy.write_text('return function() return decision.confirm("Different question?") end')
    assert replay_record_log(log)["changed"] == 2


def test_live_state_records_only_touched_preimages(tmp_path, upstream):
    policy = tmp_path / "policy.lua"
    policy.write_text("""
        return function(request, context, state)
          if state.incr("visits") > 1 then return decision.reject(409, "repeat") end
          return decision.allow("first")
        end
    """)
    store = MemoryStateStore()
    store.put("unrelated", "do-not-export")
    log = tmp_path / "records.jsonl"
    app = create_proxy_application("http://localhost", policy, state_store=store, record_out=log)
    assert rpc(app, {}) == 200
    assert rpc(app, {}) == 409
    assert upstream == ["tools/list"]
    first, second = load_record_log(log)
    assert first["state"]["input"]["initial_state"] == {}
    assert second["state"]["input"]["initial_state"] == {"visits": "1"}
    assert "do-not-export" not in log.read_text()
    assert "state" not in record_audit_event(second)
    assert replay_record_log(log)["ok"]
    assert store.get("visits") == "2"


@pytest.mark.parametrize("preset", [item["preset"] for item in list_builtin_presets()])
def test_preset_fixtures_match_middleware_and_replay(tmp_path, preset):
    root = tmp_path / preset
    copy_builtin_preset(preset, root)
    bundle = load_bundle(root)
    log = tmp_path / "fixtures.jsonl"

    async def accept(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    for fixture in bundle.manifest["fixtures"]:
        request = json.loads((root / fixture["request"]).read_text())
        context = json.loads((root / fixture["context"]).read_text()) if "context" in fixture else {}
        state = json.loads((root / fixture["state"]).read_text()) if "state" in fixture else None
        expected = simulate_policy(bundle.entrypoint, request, context=context, state_snapshot=state)
        middleware = LuaMiddleware(
            accept,
            bundle.entrypoint,
            config=LuaConfig(trace=True, read_body=True),
            state_store=SnapshotStateStore.from_snapshot(state) if state is not None else None,
        )

        async def with_fixture_context(scope, receive, send):
            for name, value in context.items():
                scope = _with_policy_context(scope, "lua", name, value)
            await middleware(scope, receive, send)

        # Only synthetic, bundled fixture credentials are recorded here.
        app = ProxyRecorderMiddleware(
            with_fixture_context, policy=bundle.entrypoint, record_out=log, redact_records=False
        )
        run_asgi(
            app,
            method=request["method"],
            path=request["path"],
            body=request.get("body", "").encode(),
            headers=[(k.encode(), v.encode()) for k, v in request.get("headers", {}).items()],
        )
        recorded = recorded_policy_result(load_record_log(log)[-1])
        assert recorded["decision"] == expected["decision"], fixture["name"]
    report = replay_record_log(log)
    assert report["record_count"] == len(bundle.manifest["fixtures"])
    assert report["ok"], report["results"]


@pytest.mark.parametrize(
    "decision",
    [
        '{action="rate_limit", key="test", limit=0, window=60}',
        '{action="rate_limit", limit=1, window=60}',
        '{action="redirect", location="/new", status=200}',
        '{action="rewrite", path="relative"}',
        '{action="rewrite", query={}, query_string="x=1"}',
        '{action="rewrite", body_base64="invalid!"}',
        '{action="set_context", context=123}',
        '{action="respond", headers="bad"}',
    ],
)
def test_invalid_decisions_fail_identically_in_live_and_simulation(tmp_path, decision):
    policy = tmp_path / "policy.lua"
    policy.write_text("return function() return " + decision + " end")
    with pytest.raises(LuaDecisionError) as simulation:
        simulate_policy(policy, {})
    with pytest.raises(LuaDecisionError) as live:
        rpc(create_proxy_application("http://localhost", policy), {})
    assert str(live.value) == str(simulation.value)
