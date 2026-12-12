from __future__ import annotations

import asyncio
import hashlib
import html
import http.client
import json
import os
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlsplit

from .cloudflare_access import CloudflareAccessConfig, evaluate_cloudflare_access
from .config import load_mcp_fabric_config, load_mcp_proxy_config, merge_mcp_proxy_config, normalize_mcp_auth_config
from .confirm import ConfirmationBroker
from .control_events import (
    EVENT_RELOAD_FAILED,
    EVENT_RELOAD_RECOVERED,
    EVENT_ROUTE_CHANGED,
    EVENT_UPSTREAM_DEGRADED,
    EVENT_UPSTREAM_RECOVERED,
    EVENT_UPSTREAM_UNHEALTHY,
    event_types,
    make_control_event,
)
from .credentials import apply_credential_header, credential_metadata, normalize_upstream_credential
from .events import build_event_dispatcher, decision_console_event
from .fabric import annotate_topology_audit, build_fabric_audit_metadata
from .fabric_control import summarize_fabric_control_state
from .http_routes import HttpRoutesMiddleware
from .leases import (
    LEASE_HEADER,
    LEASE_RENEWAL_HEADER,
    LEASE_RENEWAL_METHOD,
    TRUSTED_LEASE_SCOPE_KEY,
    LeasePolicyConfig,
    enforce_mcp_lease_policy,
    mcp_lease_error_response,
    preview_mcp_lease_catalog,
    preview_mcp_lease_policy,
    renew_lease,
)
from .manifests import load_manifest, verify_upstream_manifest
from .mcp_auth import (
    OAuthResourceConfig,
    StateDpopReplayCache,
    auth_runtime_summary,
    evaluate_oauth_request,
    oauth_resource_metadata_url,
    protected_resource_metadata,
)
from .mcp_cache import McpCacheMiddleware
from .mcp_client_requests import mcp_server_to_client_request_metadata
from .mcp_completion import (
    CompletionPolicyConfig,
    enforce_mcp_completion_request_policy,
    mcp_completion_error_response,
    mcp_completion_request_metadata,
)
from .mcp_parameter_headers import (
    VALIDATED_SCOPE_KEY,
    cached_header_bindings,
    rebuild_parameter_headers,
    validate_parameter_headers,
)
from .mcp_progress import (
    ProgressPolicyConfig,
    enforce_mcp_progress_request_policy,
    enforce_mcp_progress_response_policy,
    mcp_progress_error_response,
    mcp_progress_request_metadata,
)
from .mcp_protocol import (
    DEFAULT_MCP_PROTOCOL_VERSION,
    PROTOCOL_VERSION_META,
    UNSUPPORTED_PROTOCOL_VERSION,
    discovery_result,
    is_modern_request,
    modern_request_headers,
    modern_response_issue,
    protocol_error,
    protocol_profile,
    validate_modern_request,
)
from .mcp_resources import (
    ResourcePolicyConfig,
    enforce_mcp_resource_request_policy,
    enforce_mcp_resource_response_policy,
    mcp_resource_error_response,
    mcp_resource_request_metadata,
)
from .mcp_stdio import ManagedStdioMcpClient
from .mcp_stream import AUTH_EXPIRY_SCOPE_KEY, STREAM_SCOPE_KEY, McpStreamError, McpStreamSession, bound_auth_expiry
from .mcp_tasks import mcp_task_request_metadata
from .middleware import ASGIApp, LuaConfig, LuaMiddleware, Receive, Scope, Send
from .policy_backoff import PolicyBackoffConfig
from .public_origin import PublicOriginMiddleware
from .recorder import append_record, build_request_record, record_audit_event
from .redaction import RedactionConfig, policy_result_allowed, redact_secrets
from .request_explanations import (
    upstream_failure,
    upstream_failure_message,
    upstream_observation_failed,
    upstream_response_observation,
)
from .response_policy import ResponsePolicyConfig, enforce_mcp_response_policy
from .runtime import compile_lua_file, parse_policy_body
from .schema_policy import (
    TOOL_METADATA_KEY_PREFIX,
    TOOL_SCHEMA_KEY_PREFIX,
    SchemaPolicyConfig,
    enforce_mcp_request_schema_policy,
    enforce_mcp_response_schema_policy,
    mcp_schema_error_response,
    observe_mcp_tool_schemas,
)
from .state import MemoryStateStore, PolicyStateStore, RedisStateStore, ScopedStateStore, SQLiteStateStore, StateLimits
from .tool_catalog import CatalogProjectionConfig, project_mcp_tool_catalog_response
from .tool_risk import classify_mcp_tool
from .tunnel import TunnelAuditConfig, build_tunnel_audit_metadata
from .upstream_transports import (
    UpstreamForwardContext,
    get_upstream_transport,
)

HOP_BY_HOP_HEADERS = {
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
}
SHARE_CONTRACT_WELL_KNOWN_PATH = "/.well-known/snulbug/share-contract"
SHARE_CONTRACT_DIGEST_WELL_KNOWN_PATH = "/.well-known/snulbug/share-contract.sha256"
SHARE_SUMMARY_WELL_KNOWN_PATH = "/.well-known/snulbug/share"
SHARE_TRUST_PAGE_PATH = "/snulbug"
INTERNAL_SHARE_STATUS_PROBE = "share-status"
INTERNAL_SHARE_STATUS_REQUEST_ID = "snulbug-share-status"
INTERNAL_SHARE_STATUS_USER_AGENT = "snulbug-share-status"


@dataclass(frozen=True)
class ProxyConfig:
    upstream: str
    timeout: float = 30.0


@dataclass(frozen=True)
class StreamableHttpEdgeConfig:
    enabled: bool = True
    endpoint_path: str = "/mcp"
    require_accept: bool = True
    require_content_type: bool = True
    require_protocol_version: bool = False
    protocol_version: str = DEFAULT_MCP_PROTOCOL_VERSION
    require_session_id: bool = False
    allow_get: bool = False
    allow_delete: bool = False
    allowed_origins: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        path = self.endpoint_path or "/mcp"
        if not path.startswith("/"):
            path = f"/{path}"
        object.__setattr__(self, "endpoint_path", path.rstrip("/") or "/")


@dataclass(frozen=True)
class FacadeUpstream:
    name: str
    tool_prefix: str
    default: bool = False
    transport: str = "http"
    url: str | None = None
    command: str | None = None
    args: tuple[str, ...] = ()
    cwd: str | None = None
    env: Mapping[str, str] | None = None
    peer: str | None = None
    local_port: int | None = None
    bridge_config: str | None = None
    bridge_command: str | None = None
    bridge_args: tuple[str, ...] = ()
    bridge_cwd: str | None = None
    bridge_env: Mapping[str, str] | None = None
    bridge_private: bool = True
    bridge_ready_timeout: float = 10.0
    transport_config: Mapping[str, Any] | None = None
    manifest: Path | None = None
    manifest_required: bool = False
    manifest_secret_env: str | None = None
    manifest_secret: str | None = None
    manifest_key_id: str | None = None
    manifest_identity: str | None = None
    manifest_metadata: Mapping[str, Any] | None = None
    credential: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class FacadeHealthPolicy:
    enabled: bool = False
    failure_threshold: int = 2
    cooldown_seconds: float = 30.0
    exclude_unhealthy: bool = True

    def __post_init__(self) -> None:
        if self.failure_threshold <= 0:
            raise ValueError("facade health failure_threshold must be positive")
        if self.cooldown_seconds <= 0:
            raise ValueError("facade health cooldown_seconds must be positive")


@dataclass
class FacadeUpstreamHealth:
    name: str
    fingerprint: str
    status: str = "healthy"
    consecutive_failures: int = 0
    failure_count: int = 0
    success_count: int = 0
    reason: str | None = None
    last_error: str | None = None
    last_failure_at: str | None = None
    last_success_at: str | None = None
    unhealthy_since: str | None = None
    retry_after: float | None = None

    def to_dict(self, *, now: float | None = None) -> dict[str, Any]:
        retry_in = None
        if self.retry_after is not None and now is not None:
            retry_in = max(0.0, self.retry_after - now)
        return _drop_empty(
            {
                "name": self.name,
                "status": self.status,
                "consecutive_failures": self.consecutive_failures,
                "failure_count": self.failure_count,
                "success_count": self.success_count,
                "reason": self.reason,
                "last_error": self.last_error,
                "last_failure_at": self.last_failure_at,
                "last_success_at": self.last_success_at,
                "unhealthy_since": self.unhealthy_since,
                "retry_in_seconds": round(retry_in, 3) if retry_in is not None else None,
            }
        )


def _session_store(scope: Scope, store: PolicyStateStore | None) -> PolicyStateStore | None:
    if store is None:
        return None
    session = _single_header(_headers_to_mapping(scope.get("headers", [])).get("mcp-session-id"))
    auth = _mapping(_mapping(scope.get("lua")).get("auth"))
    identity = [session, auth.get("issuer"), auth.get("subject"), auth.get("client_id")]
    if not any(identity):
        return store
    digest = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
    return ScopedStateStore(store, f"snulbug:session:{digest}:")


class ReverseProxyApp:
    """Minimal ASGI reverse proxy app for local-dev policy gateways."""

    def __init__(
        self,
        upstream: str,
        *,
        timeout: float = 30.0,
        response_policy: ResponsePolicyConfig | None = None,
        completion_policy: CompletionPolicyConfig | None = None,
        progress_policy: ProgressPolicyConfig | None = None,
        resource_policy: ResourcePolicyConfig | None = None,
        protocol_state_store: PolicyStateStore | None = None,
        tool_pin_store: PolicyStateStore | None = None,
        schema_policy: SchemaPolicyConfig | None = None,
        tool_schema_store: PolicyStateStore | None = None,
        lease_policy: LeasePolicyConfig | None = None,
        upstream_credential: Mapping[str, Any] | None = None,
        catalog_projection: CatalogProjectionConfig | None = None,
        catalog_auth_config: Mapping[str, Any] | OAuthResourceConfig | None = None,
    ) -> None:
        parsed = urlsplit(upstream)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("upstream must be an absolute http:// or https:// URL")
        self.config = ProxyConfig(upstream=upstream.rstrip("/"), timeout=timeout)
        self._upstream = parsed
        self.response_policy = response_policy or ResponsePolicyConfig()
        self.completion_policy = completion_policy or CompletionPolicyConfig()
        self.progress_policy = progress_policy or ProgressPolicyConfig()
        self.resource_policy = resource_policy or ResourcePolicyConfig()
        self.protocol_state_store = protocol_state_store
        self.tool_pin_store = tool_pin_store
        self.schema_policy = schema_policy or SchemaPolicyConfig()
        self.tool_schema_store = tool_schema_store
        self.lease_policy = lease_policy or LeasePolicyConfig()
        self.upstream_credential = upstream_credential
        self.catalog_projection = catalog_projection or CatalogProjectionConfig()
        self.catalog_auth_config = _catalog_auth_config(catalog_auth_config)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope.get("type") != "http":
            await _send_response(send, status=404, headers=[], body=b"unsupported scope type")
            return

        body = await _read_body(receive)
        request = _jsonrpc_request(body, scope)
        schema_allowed, schema_request_metadata = enforce_mcp_request_schema_policy(
            request, config=self.schema_policy, tool_schema_store=self.tool_schema_store
        )
        # Preserve lease denial precedence without spending a call on invalid arguments.
        check_lease = enforce_mcp_lease_policy if schema_allowed else preview_mcp_lease_policy
        lease_allowed, lease_metadata = check_lease(
            request,
            scope,
            config=self.lease_policy,
        )
        if not lease_allowed:
            response = mcp_lease_error_response(request or {}, lease_metadata)
            if request is None:
                response["status"] = 403
            _set_proxy_metadata(
                scope,
                {
                    **_mcp_request_metadata(request),
                    "lease": lease_metadata,
                    "access": _composed_access_metadata(scope, lease=lease_metadata),
                },
            )
            await _send_response(
                send,
                status=response["status"],
                headers=response["headers"],
                body=response["body"],
            )
            return
        if not schema_allowed and isinstance(request, Mapping):
            response = mcp_schema_error_response(request, schema_request_metadata)
            _set_proxy_metadata(
                scope,
                {
                    **_mcp_request_metadata(request),
                    "lease": lease_metadata,
                    "access": _composed_access_metadata(scope, lease=lease_metadata),
                    "schema_validation": schema_request_metadata,
                },
            )
            await _send_response(
                send,
                status=response["status"],
                headers=response["headers"],
                body=response["body"],
            )
            return
        completion_allowed, completion_metadata = enforce_mcp_completion_request_policy(
            request,
            config=self.completion_policy,
        )
        if not completion_allowed and isinstance(request, Mapping):
            response = mcp_completion_error_response(request, completion_metadata)
            _set_proxy_metadata(
                scope,
                {
                    **_mcp_request_metadata(request),
                    "lease": lease_metadata,
                    "access": _composed_access_metadata(scope, lease=lease_metadata),
                    "schema_validation": schema_request_metadata,
                    "completion_policy": completion_metadata,
                },
            )
            await _send_response(
                send,
                status=response["status"],
                headers=response["headers"],
                body=response["body"],
            )
            return
        protocol_store = _session_store(scope, self.protocol_state_store)
        progress_allowed, progress_request_metadata = enforce_mcp_progress_request_policy(
            request,
            config=self.progress_policy,
            state_store=protocol_store,
        )
        if not progress_allowed and isinstance(request, Mapping):
            response = mcp_progress_error_response(request, progress_request_metadata)
            _set_proxy_metadata(
                scope,
                {
                    **_mcp_request_metadata(request),
                    "lease": lease_metadata,
                    "access": _composed_access_metadata(scope, lease=lease_metadata),
                    "schema_validation": schema_request_metadata,
                    **_completion_policy_metadata(completion_metadata),
                    "protocol_policy": progress_request_metadata,
                },
            )
            await _send_response(
                send,
                status=response["status"],
                headers=response["headers"],
                body=response["body"],
            )
            return
        resource_allowed, resource_request_metadata = enforce_mcp_resource_request_policy(
            request,
            config=self.resource_policy,
            state_store=protocol_store,
        )
        if not resource_allowed and isinstance(request, Mapping):
            response = mcp_resource_error_response(request, resource_request_metadata)
            _set_proxy_metadata(
                scope,
                {
                    **_mcp_request_metadata(request),
                    "lease": lease_metadata,
                    "access": _composed_access_metadata(scope, lease=lease_metadata),
                    "schema_validation": schema_request_metadata,
                    **_completion_policy_metadata(completion_metadata),
                    **_progress_policy_metadata(progress_request_metadata, {}),
                    **_resource_policy_metadata(resource_request_metadata, {}),
                },
            )
            await _send_response(
                send,
                status=response["status"],
                headers=response["headers"],
                body=response["body"],
            )
            return
        try:
            credential_broker = credential_metadata(self.upstream_credential)
            if credential_broker:
                _set_proxy_metadata(scope, {"upstream_auth": credential_broker})
            if scope.get(STREAM_SCOPE_KEY) is not None:
                response = await _forward_stream_http(
                    scope,
                    body,
                    self._upstream,
                    self._target(scope),
                    credential=self.upstream_credential,
                    timeout=self.config.timeout,
                    lease_header=self.lease_policy.header,
                )
            else:
                response = await asyncio.to_thread(self._forward, scope, body)
        except Exception as exc:
            failure = _record_upstream_exchange(scope, upstream="default", transport="http", error=exc)
            if scope.get(STREAM_SCOPE_KEY) is not None:
                raise
            await _send_response(
                send,
                status=502,
                headers=[(b"content-type", b"text/plain; charset=utf-8")],
                body=("upstream request failed: " + upstream_failure_message(failure)).encode("utf-8"),
            )
            return

        _record_upstream_exchange(scope, upstream="default", transport="http", response=response)
        response, response_metadata = enforce_mcp_response_policy(
            response,
            request=request,
            config=self.response_policy,
            tool_pin_store=self.tool_pin_store,
            tool_schema_store=self.tool_schema_store,
        )
        response, schema_response_metadata = enforce_mcp_response_schema_policy(
            response,
            request=request,
            config=self.schema_policy,
            tool_schema_store=self.tool_schema_store,
        )
        response, progress_response_metadata = enforce_mcp_progress_response_policy(
            response,
            request=request,
            config=self.progress_policy,
            state_store=protocol_store,
        )
        response, resource_response_metadata = enforce_mcp_resource_response_policy(
            response,
            request=request,
            config=self.resource_policy,
            state_store=protocol_store,
        )
        lease_catalog_metadata = preview_mcp_lease_catalog(scope, config=self.lease_policy)
        response, catalog_metadata = project_mcp_tool_catalog_response(
            response,
            request=request,
            config=self.catalog_projection,
            auth_context=_catalog_auth_context(scope),
            auth_config=self.catalog_auth_config,
            lease=lease_catalog_metadata,
        )
        schema_observe_metadata = observe_mcp_tool_schemas(
            response,
            request=request,
            config=self.schema_policy,
            tool_schema_store=self.tool_schema_store,
        )
        _set_proxy_metadata(
            scope,
            {
                **_mcp_request_metadata(request),
                "lease": lease_metadata,
                "access": _composed_access_metadata(scope, lease=lease_metadata),
                "schema_validation": _schema_metadata(
                    schema_request_metadata,
                    schema_observe_metadata,
                    schema_response_metadata,
                ),
                **_completion_policy_metadata(completion_metadata),
                **_progress_policy_metadata(progress_request_metadata, progress_response_metadata),
                **_resource_policy_metadata(resource_request_metadata, resource_response_metadata),
                "response_policy": response_metadata,
                "catalog_projection": catalog_metadata,
                "lease_catalog": lease_catalog_metadata,
            },
        )
        await _send_response(
            send,
            status=response["status"],
            headers=response["headers"],
            body=response["body"],
        )

    def _forward(self, scope: Scope, body: bytes) -> dict[str, Any]:
        connection = self._connection()
        try:
            target = self._target(scope)
            headers = _request_headers(scope.get("headers", []), self._upstream, lease_header=self.lease_policy.header)
            request = _jsonrpc_request(body, scope)
            if is_modern_request(request):
                headers = modern_request_headers(headers, request)
            headers = apply_credential_header(headers, self.upstream_credential)
            connection.request(str(scope.get("method", "GET")), target, body=body, headers=headers)
            response = connection.getresponse()
            if is_modern_request(request):
                return _read_modern_response(response, request, max_bytes=self.response_policy.max_body_bytes)
            response_body = response.read()
            return {
                "status": int(response.status),
                "headers": _response_headers(response.getheaders()),
                "body": response_body,
            }
        finally:
            connection.close()

    def _connection(self) -> http.client.HTTPConnection:
        return _connection(self._upstream, self.config.timeout)

    def _target(self, scope: Scope) -> str:
        upstream_path = self._upstream.path.rstrip("/")
        request_path = str(scope.get("path", "/"))
        path = f"{upstream_path}{request_path}" if upstream_path else request_path
        query_string = scope.get("query_string", b"")
        if isinstance(query_string, bytes):
            query = query_string.decode("latin-1")
        else:
            query = str(query_string)
        return f"{path}?{query}" if query else path

    async def _lifespan(self, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            message_type = message.get("type")
            if message_type == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message_type == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return


class ManagedHolepunchBridge:
    """Managed local Hypertele bridge for remote Holepunch MCP upstreams."""

    def __init__(
        self,
        command: str,
        args: Sequence[str],
        *,
        url: str,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        ready_timeout: float = 10.0,
        probe_timeout: float = 1.0,
    ) -> None:
        self.command = command
        self.args = tuple(args)
        self.url = url
        self.cwd = cwd
        self.env = dict(env) if env is not None else None
        self.ready_timeout = ready_timeout
        self.probe_timeout = probe_timeout
        self._process: asyncio.subprocess.Process | None = None
        self._process_loop: asyncio.AbstractEventLoop | None = None
        self._lock: asyncio.Lock | None = None
        self._lock_loop: asyncio.AbstractEventLoop | None = None

    async def ensure_ready(self) -> None:
        lock = self._lock_for_loop()
        async with lock:
            if await self._is_ready():
                return
            process = await self._ensure_process()
            deadline = asyncio.get_running_loop().time() + self.ready_timeout
            while True:
                if process.returncode is not None:
                    self._process = None
                    self._process_loop = None
                    raise RuntimeError(f"holepunch bridge exited with status {process.returncode}")
                if await self._is_ready():
                    return
                if asyncio.get_running_loop().time() >= deadline:
                    raise RuntimeError(f"holepunch bridge did not become ready at {self.url}")
                await asyncio.sleep(0.1)

    async def aclose(self) -> None:
        process = self._process
        self._process = None
        self._process_loop = None
        if process is None or process.returncode is not None:
            return
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), timeout=2.0)
        except TimeoutError:
            process.kill()
            await process.wait()

    def _lock_for_loop(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
        return self._lock

    async def _ensure_process(self) -> asyncio.subprocess.Process:
        loop = asyncio.get_running_loop()
        if self._process is not None and self._process_loop is not loop:
            await self.aclose()
        if self._process is not None and self._process.returncode is None:
            return self._process
        env = None if self.env is None else {**os.environ, **self.env}
        self._process = await asyncio.create_subprocess_exec(
            self.command,
            *self.args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=self.cwd,
            env=env,
        )
        self._process_loop = loop
        return self._process

    async def _is_ready(self) -> bool:
        return await asyncio.to_thread(_http_endpoint_reachable, self.url, self.probe_timeout)


@dataclass(eq=False)
class FacadeRouteTable:
    upstreams: tuple[FacadeUpstream, ...]
    parsed: dict[str, SplitResult]
    bridges: dict[str, ManagedHolepunchBridge]
    stdio_clients: dict[str, ManagedStdioMcpClient]
    default: FacadeUpstream
    prefixes: tuple[FacadeUpstream, ...]
    fingerprint: str
    revision: int
    active: int = 0
    retired: bool = False

    async def startup(self) -> None:
        if not self.bridges:
            return
        await asyncio.gather(*(bridge.ensure_ready() for bridge in self.bridges.values()))

    async def aclose(self) -> None:
        for client in self.stdio_clients.values():
            await client.aclose()
        for bridge in self.bridges.values():
            await bridge.aclose()

    def upstream_for_tool(self, tool_name: str) -> FacadeUpstream | None:
        for upstream in self.prefixes:
            if tool_name.startswith(upstream.tool_prefix):
                return upstream
        return None


class McpFacadeProxyApp:
    """Minimal MCP facade that serves several local MCP HTTP servers as one endpoint."""

    def __init__(
        self,
        upstreams: Sequence[FacadeUpstream | Mapping[str, Any]],
        *,
        timeout: float = 30.0,
        response_policy: ResponsePolicyConfig | None = None,
        completion_policy: CompletionPolicyConfig | None = None,
        progress_policy: ProgressPolicyConfig | None = None,
        resource_policy: ResourcePolicyConfig | None = None,
        protocol_state_store: PolicyStateStore | None = None,
        tool_pin_store: PolicyStateStore | None = None,
        schema_policy: SchemaPolicyConfig | None = None,
        tool_schema_store: PolicyStateStore | None = None,
        lease_policy: LeasePolicyConfig | None = None,
        health_policy: FacadeHealthPolicy | None = None,
        control_state_provider: Any = None,
        catalog_projection: CatalogProjectionConfig | None = None,
        catalog_auth_config: Mapping[str, Any] | OAuthResourceConfig | None = None,
    ) -> None:
        self.timeout = timeout
        self.response_policy = response_policy or ResponsePolicyConfig()
        self.completion_policy = completion_policy or CompletionPolicyConfig()
        self.progress_policy = progress_policy or ProgressPolicyConfig()
        self.resource_policy = resource_policy or ResourcePolicyConfig()
        self.protocol_state_store = protocol_state_store
        self.tool_pin_store = tool_pin_store
        self.schema_policy = schema_policy or SchemaPolicyConfig()
        self.tool_schema_store = tool_schema_store
        self.lease_policy = lease_policy or LeasePolicyConfig()
        self.health_policy = health_policy or FacadeHealthPolicy()
        self.control_state_provider = control_state_provider
        self.catalog_projection = catalog_projection or CatalogProjectionConfig()
        self.catalog_auth_config = _catalog_auth_config(catalog_auth_config)
        self._health: dict[str, FacadeUpstreamHealth] = {}
        self._routes = _build_facade_route_table(upstreams, timeout=timeout, revision=1)
        self._sync_health_upstreams(self._routes)
        self._next_revision = 2
        self._retired_routes: list[FacadeRouteTable] = []

    @property
    def upstreams(self) -> tuple[FacadeUpstream, ...]:
        return self._routes.upstreams

    @property
    def route_fingerprint(self) -> str:
        return self._routes.fingerprint

    @property
    def route_revision(self) -> int:
        return self._routes.revision

    def route_state(self) -> dict[str, Any]:
        routes = self._routes
        return {
            "revision": routes.revision,
            "fingerprint": routes.fingerprint,
            "upstreams": [_upstream_metadata(upstream) for upstream in routes.upstreams],
            "health": self._health_metadata(routes),
        }

    def route_context_for_request(self, request: Mapping[str, Any] | None) -> dict[str, Any]:
        routes = self._routes
        method = request.get("method") if isinstance(request, Mapping) else None
        context: dict[str, Any] = {
            "facade": True,
            "operation": method,
            "route_revision": routes.revision,
            "route_fingerprint": routes.fingerprint,
        }
        if method == "tools/call" and isinstance(request, Mapping):
            params = request.get("params")
            params = params if isinstance(params, Mapping) else {}
            tool_name = params.get("name")
            if isinstance(tool_name, str):
                context["tool"] = tool_name
                upstream = routes.upstream_for_tool(tool_name)
                if upstream is not None:
                    context.update(_facade_upstream_context(upstream))
                    context["matched"] = True
                    context["upstream_tool"] = tool_name.removeprefix(upstream.tool_prefix)
                else:
                    context["matched"] = False
                    context["reason_code"] = "facade.unknown_tool_prefix"
            else:
                context["matched"] = False
                context["reason_code"] = "facade.missing_tool_name"
            return _drop_empty(context)
        if method == "tools/list":
            context.update(
                {
                    "fanout": True,
                    "matched": True,
                    "upstreams": [_facade_upstream_context(upstream) for upstream in routes.upstreams],
                }
            )
            return _drop_empty(context)
        context.update(_facade_upstream_context(routes.default))
        context["matched"] = True
        context["default"] = True
        return _drop_empty(context)

    async def reload_upstreams(
        self,
        upstreams: Sequence[FacadeUpstream | Mapping[str, Any]],
        *,
        reason: str = "manual",
        force: bool = False,
    ) -> dict[str, Any]:
        reloaded_at = _utc_timestamp()
        new_routes = _build_facade_route_table(upstreams, timeout=self.timeout, revision=self._next_revision)
        current = self._routes
        if new_routes.fingerprint == current.fingerprint and not force:
            await new_routes.aclose()
            return {
                "ok": True,
                "reloaded": False,
                "reason": reason,
                "revision": current.revision,
                "fingerprint": current.fingerprint,
                "upstream_count": len(current.upstreams),
                "control_events": [],
                "event_types": [],
            }

        self._next_revision += 1
        self._routes = new_routes
        self._sync_health_upstreams(new_routes)
        await self._retire_routes(current)
        control_events = [
            make_control_event(
                EVENT_ROUTE_CHANGED,
                time=reloaded_at,
                severity="info",
                reason_code="fabric.route.reload",
                message="facade route table reloaded",
                subject={"kind": "route_table"},
                previous={
                    "revision": current.revision,
                    "fingerprint": current.fingerprint,
                    "upstreams": [upstream.name for upstream in current.upstreams],
                },
                current={
                    "revision": new_routes.revision,
                    "fingerprint": new_routes.fingerprint,
                    "upstreams": [upstream.name for upstream in new_routes.upstreams],
                },
                details={"reason": reason, "force": force},
            )
        ]
        return {
            "ok": True,
            "reloaded": True,
            "reason": reason,
            "revision": new_routes.revision,
            "previous_revision": current.revision,
            "fingerprint": new_routes.fingerprint,
            "previous_fingerprint": current.fingerprint,
            "upstream_count": len(new_routes.upstreams),
            "upstreams": [upstream.name for upstream in new_routes.upstreams],
            "force": force,
            "control_events": control_events,
            "event_types": event_types(control_events),
        }

    def _sync_health_upstreams(self, routes: FacadeRouteTable) -> None:
        if not self.health_policy.enabled:
            self._health = {}
            return
        active = {upstream.name: _health_upstream_fingerprint(upstream) for upstream in routes.upstreams}
        for name in list(self._health):
            if name not in active:
                del self._health[name]
        for name, fingerprint in active.items():
            current = self._health.get(name)
            if current is None or current.fingerprint != fingerprint:
                self._health[name] = FacadeUpstreamHealth(name=name, fingerprint=fingerprint)

    def _health_metadata(
        self,
        routes: FacadeRouteTable,
        *,
        skipped: Sequence[str] = (),
        failures: Sequence[Mapping[str, Any]] = (),
        control_events: Sequence[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        if not self.health_policy.enabled:
            return {"enabled": False}
        now = time.monotonic()
        return _drop_empty(
            {
                "enabled": True,
                "failure_threshold": self.health_policy.failure_threshold,
                "cooldown_seconds": self.health_policy.cooldown_seconds,
                "exclude_unhealthy": self.health_policy.exclude_unhealthy,
                "upstreams": {
                    upstream.name: self._health_state(upstream).to_dict(now=now) for upstream in routes.upstreams
                },
                "skipped": list(skipped),
                "failures": list(failures),
                "control_events": list(control_events),
                "event_types": event_types(list(control_events)),
            }
        )

    def _health_metadata_field(
        self,
        routes: FacadeRouteTable,
        *,
        skipped: Sequence[str] = (),
        failures: Sequence[Mapping[str, Any]] = (),
        control_events: Sequence[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        if not self.health_policy.enabled:
            return {}
        return {
            "upstream_health": self._health_metadata(
                routes,
                skipped=skipped,
                failures=failures,
                control_events=control_events,
            )
        }

    def _health_state(self, upstream: FacadeUpstream) -> FacadeUpstreamHealth:
        state = self._health.get(upstream.name)
        fingerprint = _health_upstream_fingerprint(upstream)
        if state is None or state.fingerprint != fingerprint:
            state = FacadeUpstreamHealth(name=upstream.name, fingerprint=fingerprint)
            if self.health_policy.enabled:
                self._health[upstream.name] = state
        return state

    def _current_operational_controls(self) -> dict[str, Any]:
        if self.control_state_provider is None:
            return summarize_fabric_control_state(None)
        state = self.control_state_provider()
        return summarize_fabric_control_state(state)

    def _should_route_upstream(self, upstream: FacadeUpstream, controls: Mapping[str, Any] | None = None) -> bool:
        if self._upstream_disabled_by_controls(upstream, controls):
            return False
        if not self.health_policy.enabled or not self.health_policy.exclude_unhealthy:
            return True
        state = self._health_state(upstream)
        if state.status != "unhealthy":
            return True
        return state.retry_after is None or time.monotonic() >= state.retry_after

    def _upstream_disabled_by_controls(
        self,
        upstream: FacadeUpstream,
        controls: Mapping[str, Any] | None = None,
    ) -> bool:
        control_summary = _mapping(controls)
        if control_summary.get("paused"):
            return True
        return upstream.name in set(control_summary.get("disabled_upstreams", []))

    def _record_upstream_success(self, upstream: FacadeUpstream, *, operation: str) -> list[dict[str, Any]]:
        if not self.health_policy.enabled:
            return []
        state = self._health_state(upstream)
        previous_status = state.status
        state.success_count += 1
        state.consecutive_failures = 0
        state.status = "healthy"
        state.reason = None
        state.last_error = None
        state.last_success_at = _utc_timestamp()
        state.unhealthy_since = None
        state.retry_after = None
        if previous_status == "healthy":
            return []
        return [
            make_control_event(
                EVENT_UPSTREAM_RECOVERED,
                time=state.last_success_at,
                severity="info",
                reason_code="fabric.upstream.recovered",
                message=f"upstream {upstream.name!r} recovered",
                subject={"kind": "upstream", "name": upstream.name},
                previous={"status": previous_status},
                current=state.to_dict(now=time.monotonic()),
                details={"operation": operation},
            )
        ]

    def _record_upstream_failure(
        self,
        upstream: FacadeUpstream,
        *,
        operation: str,
        reason: str,
        error: str,
    ) -> list[dict[str, Any]]:
        if not self.health_policy.enabled:
            return []
        state = self._health_state(upstream)
        previous_status = state.status
        state.failure_count += 1
        state.consecutive_failures += 1
        state.reason = reason
        state.last_error = error
        state.last_failure_at = _utc_timestamp()
        if state.consecutive_failures >= self.health_policy.failure_threshold:
            state.status = "unhealthy"
            if state.unhealthy_since is None:
                state.unhealthy_since = state.last_failure_at
            state.retry_after = time.monotonic() + self.health_policy.cooldown_seconds
        else:
            state.status = "degraded"
            state.retry_after = None

        if state.status == previous_status:
            return []
        event_type = EVENT_UPSTREAM_UNHEALTHY if state.status == "unhealthy" else EVENT_UPSTREAM_DEGRADED
        reason_code = "fabric.upstream.unhealthy" if state.status == "unhealthy" else "fabric.upstream.degraded"
        return [
            make_control_event(
                event_type,
                time=state.last_failure_at,
                severity="warning",
                reason_code=reason_code,
                message=f"upstream {upstream.name!r} marked {state.status}",
                subject={"kind": "upstream", "name": upstream.name},
                previous={"status": previous_status},
                current=state.to_dict(now=time.monotonic()),
                details={"operation": operation, "reason": reason, "error": error},
            )
        ]

    def _acquire_routes(self) -> FacadeRouteTable:
        routes = self._routes
        routes.active += 1
        return routes

    async def _release_routes(self, routes: FacadeRouteTable) -> None:
        routes.active = max(0, routes.active - 1)
        if routes.retired and routes.active == 0:
            if routes in self._retired_routes:
                self._retired_routes.remove(routes)
            await routes.aclose()

    async def _retire_routes(self, routes: FacadeRouteTable) -> None:
        routes.retired = True
        if routes.active:
            self._retired_routes.append(routes)
            return
        await routes.aclose()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope.get("type") != "http":
            await _send_response(send, status=404, headers=[], body=b"unsupported scope type")
            return

        routes = self._acquire_routes()
        controls = self._current_operational_controls()
        try:
            body = await _read_body(receive)
            request = parse_policy_body(body, scope) if body else {}
            if request is None:
                await self._send_jsonrpc_error(send, request_id=None, code=-32700, message="invalid JSON-RPC body")
                return
            if not isinstance(request, Mapping) or isinstance(request, list):
                await self._send_jsonrpc_error(
                    send,
                    request_id=None,
                    code=-32600,
                    message="facade mode requires one JSON-RPC request",
                )
                return

            # Tool execution is charged later, after route admission. Discovery
            # and other methods validate a supplied selection without charging it.
            if request.get("method") != "tools/call":
                lease_allowed, lease_metadata = enforce_mcp_lease_policy(request, scope, config=self.lease_policy)
                _set_proxy_metadata(
                    scope,
                    {"lease": lease_metadata, "access": _composed_access_metadata(scope, lease=lease_metadata)},
                )
                if not lease_allowed:
                    await _send_response(send, **mcp_lease_error_response(request, lease_metadata))
                    return

            protocol_store = _session_store(scope, self.protocol_state_store)
            progress_allowed, progress_request_metadata = enforce_mcp_progress_request_policy(
                request,
                config=self.progress_policy,
                state_store=protocol_store,
            )
            if not progress_allowed:
                response = mcp_progress_error_response(request, progress_request_metadata)
                _set_proxy_metadata(
                    scope,
                    {
                        **_mcp_request_metadata(request),
                        "facade": True,
                        "operation": request.get("method"),
                        "protocol_policy": progress_request_metadata,
                        "route_revision": routes.revision,
                        "route_fingerprint": routes.fingerprint,
                    },
                )
                await _send_response(
                    send,
                    status=response["status"],
                    headers=response["headers"],
                    body=response["body"],
                )
                return

            resource_allowed, resource_request_metadata = enforce_mcp_resource_request_policy(
                request,
                config=self.resource_policy,
                state_store=protocol_store,
            )
            if not resource_allowed:
                response = mcp_resource_error_response(request, resource_request_metadata)
                _set_proxy_metadata(
                    scope,
                    {
                        **_mcp_request_metadata(request),
                        "facade": True,
                        "operation": request.get("method"),
                        **_progress_policy_metadata(progress_request_metadata, {}),
                        **_resource_policy_metadata(resource_request_metadata, {}),
                        "route_revision": routes.revision,
                        "route_fingerprint": routes.fingerprint,
                    },
                )
                await _send_response(
                    send,
                    status=response["status"],
                    headers=response["headers"],
                    body=response["body"],
                )
                return

            method = request.get("method")
            if method == "tools/list":
                await self._list_tools(
                    routes,
                    scope,
                    request,
                    body,
                    send,
                    controls=controls,
                    protocol_store=protocol_store,
                    progress_request_metadata=progress_request_metadata,
                    resource_request_metadata=resource_request_metadata,
                )
                return
            if method == "tools/call":
                await self._call_tool(
                    routes,
                    scope,
                    request,
                    send,
                    controls=controls,
                    protocol_store=protocol_store,
                    progress_request_metadata=progress_request_metadata,
                    resource_request_metadata=resource_request_metadata,
                )
                return

            await self._forward_to_default(
                routes,
                scope,
                body,
                send,
                protocol_store=protocol_store,
                progress_request_metadata=progress_request_metadata,
                resource_request_metadata=resource_request_metadata,
            )
        finally:
            await self._release_routes(routes)

    async def _upstream_tool_pages(
        self, routes: FacadeRouteTable, upstream: FacadeUpstream, scope: Scope, body: bytes, request: Mapping[str, Any]
    ) -> tuple[int, list[Any] | None]:
        # Cursors belong to a single upstream. Only publish a complete catalog
        # so a failed continuation can't replace the pinned tool set with a prefix.
        tools: list[Any] = []
        seen: set[str] = set()
        remaining = self.response_policy.max_body_bytes or 2 * 1024 * 1024
        for _ in range(32):
            response = await self._forward(routes, upstream, scope, body, request)
            status = response["status"]
            if not 200 <= status < 300:
                return status, None
            remaining -= len(response["body"])
            if remaining < 0:
                raise McpStreamError("Upstream tool catalog exceeds the response limit")
            try:
                payload = json.loads(response["body"].decode("utf-8"))
            except (ValueError, RecursionError):
                return status, None
            result = _mapping(_mapping(payload).get("result"))
            if not isinstance(result.get("tools"), list):
                return status, None
            tools.extend(result["tools"])
            cursor = result.get("nextCursor")
            if cursor is None:
                return status, tools
            if not isinstance(cursor, str) or not cursor or cursor in seen:
                raise McpStreamError("Invalid or repeated tools/list cursor")
            seen.add(cursor)
            request = {**request, "params": {**_mapping(request.get("params")), "cursor": cursor}}
            body = json.dumps(request, separators=(",", ":")).encode()
        raise McpStreamError("Upstream tool catalog exceeds 32 pages")

    async def _list_tools(
        self,
        routes: FacadeRouteTable,
        scope: Scope,
        request: Mapping[str, Any],
        body: bytes,
        send: Send,
        controls: Mapping[str, Any],
        protocol_store: PolicyStateStore | None,
        progress_request_metadata: Mapping[str, Any],
        resource_request_metadata: Mapping[str, Any],
    ) -> None:
        if _mapping(request.get("params")).get("cursor") is not None:
            await self._send_jsonrpc_error(
                send, request_id=request.get("id"), code=-32602, message="Facade tools/list returns a single catalog"
            )
            return
        responses = []
        skipped: list[str] = []
        failures: list[dict[str, Any]] = []
        health_events: list[dict[str, Any]] = []
        for upstream in routes.upstreams:
            if not self._should_route_upstream(upstream, controls):
                skipped.append(upstream.name)
                continue
            try:
                status, page_tools = await self._upstream_tool_pages(routes, upstream, scope, body, request)
            except Exception as exc:
                if scope.get(STREAM_SCOPE_KEY) is not None:
                    exc = exc if isinstance(exc, McpStreamError) else McpStreamError("MCP upstream stream failed")
                if not self.health_policy.enabled:
                    if scope.get(STREAM_SCOPE_KEY) is not None:
                        raise exc
                    await self._send_upstream_failure(send, upstream, exc, request_id=request.get("id"))
                    return
                safe_error = upstream_failure_message(upstream_failure(exc, transport=upstream.transport))
                failures.append({"upstream": upstream.name, "reason": "exception", "error": safe_error})
                health_events.extend(
                    self._record_upstream_failure(
                        upstream,
                        operation="tools/list",
                        reason="exception",
                        error=safe_error,
                    )
                )
                if scope.get(STREAM_SCOPE_KEY) is not None:
                    _set_proxy_metadata(
                        scope,
                        self._health_metadata_field(routes, failures=failures, control_events=health_events),
                    )
                    raise exc
                continue
            if not 200 <= status < 300:
                if self.health_policy.enabled:
                    failures.append(
                        {
                            "upstream": upstream.name,
                            "reason": "http_status",
                            "status": status,
                        }
                    )
                    health_events.extend(
                        self._record_upstream_failure(
                            upstream,
                            operation="tools/list",
                            reason="http_status",
                            error=f"HTTP {status}",
                        )
                    )
                    continue
                await self._send_jsonrpc_error(
                    send,
                    request_id=request.get("id"),
                    code=-32000,
                    message=f"upstream {upstream.name!r} returned HTTP {status}",
                    status=502,
                )
                return
            responses.append((upstream, page_tools))

        if not responses and (skipped or failures):
            _set_proxy_metadata(
                scope,
                {
                    "facade": True,
                    "operation": "tools/list",
                    "upstreams": [upstream.name for upstream in routes.upstreams],
                    "route_revision": routes.revision,
                    "route_fingerprint": routes.fingerprint,
                    "operational_controls": _copy_jsonish(controls),
                    **self._health_metadata_field(
                        routes,
                        skipped=skipped,
                        failures=failures,
                        control_events=health_events,
                    ),
                },
            )
            await self._send_jsonrpc_error(
                send,
                request_id=request.get("id"),
                code=-32000,
                message="no healthy facade upstreams available",
                status=503,
            )
            return

        tools = []
        successful_upstreams = []
        for upstream, upstream_tools in responses:
            if not isinstance(upstream_tools, list):
                _record_upstream_exchange(
                    scope,
                    upstream=upstream.name,
                    transport=upstream.transport,
                    failure={"failure_code": "upstream.invalid_response", "execution": "response_received"},
                )
                if self.health_policy.enabled:
                    failures.append({"upstream": upstream.name, "reason": "missing_result_tools"})
                    health_events.extend(
                        self._record_upstream_failure(
                            upstream,
                            operation="tools/list",
                            reason="missing_result_tools",
                            error="upstream did not return result.tools",
                        )
                    )
                    continue
                await self._send_jsonrpc_error(
                    send,
                    request_id=request.get("id"),
                    code=-32000,
                    message=f"upstream {upstream.name!r} did not return result.tools",
                    status=502,
                )
                return
            successful_upstreams.append(upstream.name)
            health_events.extend(self._record_upstream_success(upstream, operation="tools/list"))
            for tool in upstream_tools:
                if not isinstance(tool, Mapping) or not isinstance(tool.get("name"), str):
                    continue
                decorated = dict(tool)
                decorated["name"] = f"{upstream.tool_prefix}{tool['name']}"
                tools.append(decorated)

        if self.health_policy.enabled and not successful_upstreams and (skipped or failures):
            _set_proxy_metadata(
                scope,
                {
                    "facade": True,
                    "operation": "tools/list",
                    "upstreams": [upstream.name for upstream in routes.upstreams],
                    "route_revision": routes.revision,
                    "route_fingerprint": routes.fingerprint,
                    "operational_controls": _copy_jsonish(controls),
                    **self._health_metadata_field(
                        routes,
                        skipped=skipped,
                        failures=failures,
                        control_events=health_events,
                    ),
                },
            )
            await self._send_jsonrpc_error(
                send,
                request_id=request.get("id"),
                code=-32000,
                message="no healthy facade upstreams available",
                status=503,
            )
            return

        _set_proxy_metadata(
            scope,
            {
                "facade": True,
                "operation": "tools/list",
                "upstreams": [upstream.name for upstream in routes.upstreams],
                "fanout_upstreams": [upstream.name for upstream, _tools in responses],
                "available_upstreams": successful_upstreams,
                "upstream_transports": [_upstream_metadata(upstream) for upstream in routes.upstreams],
                "tool_count": len(tools),
                "route_revision": routes.revision,
                "route_fingerprint": routes.fingerprint,
                "operational_controls": _copy_jsonish(controls),
                **self._health_metadata_field(
                    routes,
                    skipped=skipped,
                    failures=failures,
                    control_events=health_events,
                ),
            },
        )
        response, response_metadata = enforce_mcp_response_policy(
            _json_response(
                {
                    "jsonrpc": "2.0",
                    "id": request.get("id"),
                    "result": {
                        "tools": tools,
                        **(
                            {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"}
                            if is_modern_request(request)
                            else {}
                        ),
                    },
                }
            ),
            request=request,
            config=self.response_policy,
            tool_pin_store=self.tool_pin_store,
            tool_schema_store=self.tool_schema_store,
        )
        response, progress_response_metadata = enforce_mcp_progress_response_policy(
            response,
            request=request,
            config=self.progress_policy,
            state_store=protocol_store,
        )
        response, resource_response_metadata = enforce_mcp_resource_response_policy(
            response,
            request=request,
            config=self.resource_policy,
            state_store=protocol_store,
        )
        lease_catalog_metadata = preview_mcp_lease_catalog(scope, config=self.lease_policy)
        response, catalog_metadata = project_mcp_tool_catalog_response(
            response,
            request=request,
            config=self.catalog_projection,
            auth_context=_catalog_auth_context(scope),
            auth_config=self.catalog_auth_config,
            lease=lease_catalog_metadata,
        )
        schema_observe_metadata = observe_mcp_tool_schemas(
            response,
            request=request,
            config=self.schema_policy,
            tool_schema_store=self.tool_schema_store,
        )
        _set_proxy_metadata(
            scope,
            {
                "schema_validation": schema_observe_metadata,
                **_progress_policy_metadata(progress_request_metadata, progress_response_metadata),
                **_resource_policy_metadata(resource_request_metadata, resource_response_metadata),
                "response_policy": response_metadata,
                "catalog_projection": catalog_metadata,
                "lease_catalog": lease_catalog_metadata,
            },
        )
        await _send_response(
            send,
            status=response["status"],
            headers=response["headers"],
            body=response["body"],
        )

    async def _call_tool(
        self,
        routes: FacadeRouteTable,
        scope: Scope,
        request: Mapping[str, Any],
        send: Send,
        controls: Mapping[str, Any],
        protocol_store: PolicyStateStore | None,
        progress_request_metadata: Mapping[str, Any],
        resource_request_metadata: Mapping[str, Any],
    ) -> None:
        params = request.get("params")
        if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
            await self._send_jsonrpc_error(
                send,
                request_id=request.get("id"),
                code=-32602,
                message="tools/call params.name is required",
            )
            return

        tool_name = params["name"]
        upstream = routes.upstream_for_tool(tool_name)
        if upstream is None:
            await self._send_jsonrpc_error(
                send,
                request_id=request.get("id"),
                code=-32602,
                message=f"unknown facade tool prefix for {tool_name!r}",
                status=404,
            )
            return

        operationally_disabled = self._upstream_disabled_by_controls(upstream, controls)
        if operationally_disabled or not self._should_route_upstream(upstream, controls):
            _set_proxy_metadata(
                scope,
                {
                    "facade": True,
                    "operation": "tools/call",
                    "upstream": upstream.name,
                    "upstream_transport": upstream.transport,
                    "upstream_metadata": _upstream_metadata(upstream),
                    "tool": tool_name,
                    "route_revision": routes.revision,
                    "route_fingerprint": routes.fingerprint,
                    "operational_controls": _copy_jsonish(controls),
                    **self._health_metadata_field(routes, skipped=[upstream.name]),
                },
            )
            await self._send_jsonrpc_error(
                send,
                request_id=request.get("id"),
                code=-32000,
                message=(
                    f"facade upstream {upstream.name!r} is unavailable by operational control"
                    if operationally_disabled
                    else f"facade upstream {upstream.name!r} is unhealthy"
                ),
                status=503,
            )
            return

        schema_allowed, schema_request_metadata = enforce_mcp_request_schema_policy(
            request, config=self.schema_policy, tool_schema_store=self.tool_schema_store
        )
        check_lease = enforce_mcp_lease_policy if schema_allowed else preview_mcp_lease_policy
        lease_allowed, lease_metadata = check_lease(
            request,
            scope,
            config=self.lease_policy,
        )
        if not lease_allowed:
            response = mcp_lease_error_response(request, lease_metadata)
            _set_proxy_metadata(
                scope,
                {
                    "facade": True,
                    "operation": "tools/call",
                    "upstream": upstream.name,
                    "upstream_transport": upstream.transport,
                    "upstream_metadata": _upstream_metadata(upstream),
                    "tool": tool_name,
                    "lease": lease_metadata,
                    "access": _composed_access_metadata(scope, lease=lease_metadata),
                    "route_revision": routes.revision,
                    "route_fingerprint": routes.fingerprint,
                },
            )
            await _send_response(
                send,
                status=response["status"],
                headers=response["headers"],
                body=response["body"],
            )
            return

        if not schema_allowed:
            response = mcp_schema_error_response(request, schema_request_metadata)
            _set_proxy_metadata(
                scope,
                {
                    "facade": True,
                    "operation": "tools/call",
                    "upstream": upstream.name,
                    "upstream_transport": upstream.transport,
                    "upstream_metadata": _upstream_metadata(upstream),
                    "tool": tool_name,
                    "lease": lease_metadata,
                    "access": _composed_access_metadata(scope, lease=lease_metadata),
                    "schema_validation": schema_request_metadata,
                    "route_revision": routes.revision,
                    "route_fingerprint": routes.fingerprint,
                },
            )
            await _send_response(
                send,
                status=response["status"],
                headers=response["headers"],
                body=response["body"],
            )
            return

        rewritten = dict(request)
        rewritten_params = dict(params)
        rewritten_params["name"] = tool_name.removeprefix(upstream.tool_prefix)
        rewritten["params"] = rewritten_params
        body = json.dumps(rewritten, separators=(",", ":")).encode("utf-8")
        health_events: list[dict[str, Any]] = []
        health_failures: list[dict[str, Any]] = []
        try:
            response = await self._forward(routes, upstream, scope, body, rewritten)
        except Exception as exc:
            safe_error = upstream_failure_message(upstream_failure(exc, transport=upstream.transport))
            if scope.get(STREAM_SCOPE_KEY) is not None:
                exc = exc if isinstance(exc, McpStreamError) else McpStreamError("MCP upstream stream failed")
            if self.health_policy.enabled:
                health_failures.append({"upstream": upstream.name, "reason": "exception", "error": safe_error})
                health_events.extend(
                    self._record_upstream_failure(
                        upstream,
                        operation="tools/call",
                        reason="exception",
                        error=safe_error,
                    )
                )
                _set_proxy_metadata(
                    scope,
                    {
                        "facade": True,
                        "operation": "tools/call",
                        "upstream": upstream.name,
                        "upstream_transport": upstream.transport,
                        "upstream_metadata": _upstream_metadata(upstream),
                        "tool": tool_name,
                        "upstream_tool": rewritten_params["name"],
                        "route_revision": routes.revision,
                        "route_fingerprint": routes.fingerprint,
                        **self._health_metadata_field(
                            routes,
                            failures=health_failures,
                            control_events=health_events,
                        ),
                    },
                )
            if scope.get(STREAM_SCOPE_KEY) is not None:
                raise exc
            await self._send_upstream_failure(send, upstream, exc, request_id=request.get("id"))
            return
        if response["status"] >= 500:
            health_failures.append({"upstream": upstream.name, "reason": "http_status", "status": response["status"]})
            health_events.extend(
                self._record_upstream_failure(
                    upstream,
                    operation="tools/call",
                    reason="http_status",
                    error=f"HTTP {response['status']}",
                )
            )
        else:
            health_events.extend(self._record_upstream_success(upstream, operation="tools/call"))

        response, response_metadata = enforce_mcp_response_policy(
            response,
            request=request,
            config=self.response_policy,
            tool_pin_store=self.tool_pin_store,
            tool_schema_store=self.tool_schema_store,
        )
        response, schema_response_metadata = enforce_mcp_response_schema_policy(
            response,
            request=request,
            config=self.schema_policy,
            tool_schema_store=self.tool_schema_store,
        )
        response, progress_response_metadata = enforce_mcp_progress_response_policy(
            response,
            request=request,
            config=self.progress_policy,
            state_store=protocol_store,
        )
        response, resource_response_metadata = enforce_mcp_resource_response_policy(
            response,
            request=request,
            config=self.resource_policy,
            state_store=protocol_store,
        )
        _set_proxy_metadata(
            scope,
            {
                "facade": True,
                "operation": "tools/call",
                "upstream": upstream.name,
                "upstream_transport": upstream.transport,
                "upstream_metadata": _upstream_metadata(upstream),
                "tool": tool_name,
                "upstream_tool": rewritten_params["name"],
                "lease": lease_metadata,
                "access": _composed_access_metadata(scope, lease=lease_metadata),
                "schema_validation": _schema_metadata(
                    schema_request_metadata,
                    {},
                    schema_response_metadata,
                ),
                **_progress_policy_metadata(progress_request_metadata, progress_response_metadata),
                **_resource_policy_metadata(resource_request_metadata, resource_response_metadata),
                "response_policy": response_metadata,
                "route_revision": routes.revision,
                "route_fingerprint": routes.fingerprint,
                **self._health_metadata_field(
                    routes,
                    failures=health_failures,
                    control_events=health_events,
                ),
            },
        )
        await _send_response(
            send,
            status=response["status"],
            headers=response["headers"],
            body=response["body"],
        )

    async def _forward_to_default(
        self,
        routes: FacadeRouteTable,
        scope: Scope,
        body: bytes,
        send: Send,
        *,
        protocol_store: PolicyStateStore | None,
        progress_request_metadata: Mapping[str, Any],
        resource_request_metadata: Mapping[str, Any],
    ) -> None:
        request = _jsonrpc_request(body, scope) or {}
        completion_allowed, completion_metadata = enforce_mcp_completion_request_policy(
            request if isinstance(request, Mapping) else None,
            config=self.completion_policy,
        )
        if not completion_allowed and isinstance(request, Mapping):
            response = mcp_completion_error_response(request, completion_metadata)
            _set_proxy_metadata(
                scope,
                {
                    **_mcp_request_metadata(request),
                    "facade": True,
                    "operation": "default",
                    "upstream": routes.default.name,
                    "upstream_transport": routes.default.transport,
                    "upstream_metadata": _upstream_metadata(routes.default),
                    "completion_policy": completion_metadata,
                    **_progress_policy_metadata(progress_request_metadata, {}),
                    **_resource_policy_metadata(resource_request_metadata, {}),
                    "route_revision": routes.revision,
                    "route_fingerprint": routes.fingerprint,
                },
            )
            await _send_response(
                send,
                status=response["status"],
                headers=response["headers"],
                body=response["body"],
            )
            return
        if not self._should_route_upstream(routes.default):
            _set_proxy_metadata(
                scope,
                {
                    "facade": True,
                    "operation": "default",
                    "upstream": routes.default.name,
                    "upstream_transport": routes.default.transport,
                    "upstream_metadata": _upstream_metadata(routes.default),
                    "route_revision": routes.revision,
                    "route_fingerprint": routes.fingerprint,
                    **self._health_metadata_field(routes, skipped=[routes.default.name]),
                },
            )
            await self._send_jsonrpc_error(
                send,
                request_id=None,
                code=-32000,
                message=f"facade upstream {routes.default.name!r} is unhealthy",
                status=503,
            )
            return
        health_events: list[dict[str, Any]] = []
        health_failures: list[dict[str, Any]] = []
        try:
            response = await self._forward(
                routes,
                routes.default,
                scope,
                body,
                request if isinstance(request, Mapping) else {},
            )
        except Exception as exc:
            safe_error = upstream_failure_message(upstream_failure(exc, transport=routes.default.transport))
            if scope.get(STREAM_SCOPE_KEY) is not None:
                exc = exc if isinstance(exc, McpStreamError) else McpStreamError("MCP upstream stream failed")
            if self.health_policy.enabled:
                health_failures.append({"upstream": routes.default.name, "reason": "exception", "error": safe_error})
                health_events.extend(
                    self._record_upstream_failure(
                        routes.default,
                        operation="default",
                        reason="exception",
                        error=safe_error,
                    )
                )
                _set_proxy_metadata(
                    scope,
                    {
                        "facade": True,
                        "operation": "default",
                        "upstream": routes.default.name,
                        "upstream_transport": routes.default.transport,
                        "upstream_metadata": _upstream_metadata(routes.default),
                        "route_revision": routes.revision,
                        "route_fingerprint": routes.fingerprint,
                        **self._health_metadata_field(
                            routes,
                            failures=health_failures,
                            control_events=health_events,
                        ),
                    },
                )
            if scope.get(STREAM_SCOPE_KEY) is not None:
                raise exc
            await self._send_upstream_failure(
                send,
                routes.default,
                exc,
                request_id=request.get("id") if isinstance(request, Mapping) else None,
            )
            return
        if response["status"] >= 500:
            health_failures.append(
                {"upstream": routes.default.name, "reason": "http_status", "status": response["status"]}
            )
            health_events.extend(
                self._record_upstream_failure(
                    routes.default,
                    operation="default",
                    reason="http_status",
                    error=f"HTTP {response['status']}",
                )
            )
        else:
            health_events.extend(self._record_upstream_success(routes.default, operation="default"))

        response, response_metadata = enforce_mcp_response_policy(
            response,
            request=request if isinstance(request, Mapping) else None,
            config=self.response_policy,
            tool_pin_store=self.tool_pin_store,
            tool_schema_store=self.tool_schema_store,
        )
        response, progress_response_metadata = enforce_mcp_progress_response_policy(
            response,
            request=request if isinstance(request, Mapping) else None,
            config=self.progress_policy,
            state_store=protocol_store,
        )
        response, resource_response_metadata = enforce_mcp_resource_response_policy(
            response,
            request=request if isinstance(request, Mapping) else None,
            config=self.resource_policy,
            state_store=protocol_store,
        )
        _set_proxy_metadata(
            scope,
            {
                "facade": True,
                "operation": "default",
                "upstream": routes.default.name,
                "upstream_transport": routes.default.transport,
                "upstream_metadata": _upstream_metadata(routes.default),
                **_completion_policy_metadata(completion_metadata),
                **_progress_policy_metadata(progress_request_metadata, progress_response_metadata),
                **_resource_policy_metadata(resource_request_metadata, resource_response_metadata),
                "response_policy": response_metadata,
                "route_revision": routes.revision,
                "route_fingerprint": routes.fingerprint,
                **self._health_metadata_field(
                    routes,
                    failures=health_failures,
                    control_events=health_events,
                ),
            },
        )
        await _send_response(
            send,
            status=response["status"],
            headers=response["headers"],
            body=response["body"],
        )

    async def _forward(
        self,
        routes: FacadeRouteTable,
        upstream: FacadeUpstream,
        scope: Scope,
        body: bytes,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        try:
            response = await self._forward_upstream(routes, upstream, scope, body, request)
        except Exception as exc:
            _record_upstream_exchange(scope, upstream=upstream.name, transport=upstream.transport, error=exc)
            raise
        _record_upstream_exchange(scope, upstream=upstream.name, transport=upstream.transport, response=response)
        return response

    async def _forward_upstream(
        self,
        routes: FacadeRouteTable,
        upstream: FacadeUpstream,
        scope: Scope,
        body: bytes,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        scope = {**scope, "headers": _strip_lease_headers(scope.get("headers", []), self.lease_policy.header)}
        scope.pop(TRUSTED_LEASE_SCOPE_KEY, None)
        transport = get_upstream_transport(upstream.transport)
        if is_modern_request(request) and transport.http_target(upstream) is None and upstream.transport != "stdio":
            return _json_response(
                protocol_error(request.get("id"), -32000, "Modern preview requires an HTTP or managed stdio transport"),
                status=502,
            )
        response = await transport.forward(
            UpstreamForwardContext(
                upstream=upstream,
                scope=scope,
                body=body,
                request=request,
                parsed=routes.parsed,
                stdio_clients=routes.stdio_clients,
                bridges=routes.bridges,
                forward_http=lambda: (
                    _forward_stream_http(
                        scope,
                        body,
                        routes.parsed[upstream.name],
                        _exact_target(routes.parsed[upstream.name]),
                        credential=upstream.credential,
                        timeout=self.timeout,
                        lease_header=self.lease_policy.header,
                    )
                    if scope.get(STREAM_SCOPE_KEY) is not None
                    else asyncio.to_thread(self._forward_http, routes, upstream, scope, body)
                ),
            )
        )
        if is_modern_request(request):
            issue = modern_response_issue(response["body"], request)
            if issue:
                raise McpStreamError(issue)
            stream = scope.get(STREAM_SCOPE_KEY)
            if stream is not None:
                stream.terminal(response["body"], response["status"], response["headers"])
        return response

    def _forward_http(
        self,
        routes: FacadeRouteTable,
        upstream: FacadeUpstream,
        scope: Scope,
        body: bytes,
    ) -> dict[str, Any]:
        parsed = routes.parsed[upstream.name]
        connection = _connection(parsed, self.timeout)
        try:
            headers = _request_headers(
                scope.get("headers", []), parsed, content_length=len(body), lease_header=self.lease_policy.header
            )
            request = _jsonrpc_request(body, scope)
            if is_modern_request(request):
                headers = modern_request_headers(headers, request)
            headers = apply_credential_header(headers, upstream.credential)
            connection.request(str(scope.get("method", "POST")), _exact_target(parsed), body=body, headers=headers)
            response = connection.getresponse()
            if is_modern_request(request):
                return _read_modern_response(response, request, max_bytes=self.response_policy.max_body_bytes)
            response_body = response.read()
            return {
                "status": int(response.status),
                "headers": _response_headers(response.getheaders()),
                "body": response_body,
            }
        finally:
            connection.close()

    async def aclose(self) -> None:
        await self._routes.aclose()
        for routes in list(self._retired_routes):
            await routes.aclose()
        self._retired_routes.clear()

    async def startup(self) -> None:
        await self._routes.startup()

    async def _lifespan(self, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            message_type = message.get("type")
            if message_type == "lifespan.startup":
                try:
                    await self.startup()
                except Exception as exc:
                    await send(
                        {
                            "type": "lifespan.startup.failed",
                            "message": f"snulbug facade startup failed: {exc}",
                        }
                    )
                    return
                await send({"type": "lifespan.startup.complete"})
            elif message_type == "lifespan.shutdown":
                await self.aclose()
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def _send_upstream_failure(
        self,
        send: Send,
        upstream: FacadeUpstream,
        exc: Exception,
        *,
        request_id: Any = None,
    ) -> None:
        await self._send_jsonrpc_error(
            send,
            request_id=request_id,
            code=-32000,
            message="upstream request failed: "
            + upstream_failure_message(upstream_failure(exc, transport=upstream.transport)),
            status=502,
        )

    async def _send_jsonrpc_error(
        self,
        send: Send,
        *,
        request_id: Any,
        code: int,
        message: str,
        status: int = 400,
    ) -> None:
        await _send_json(
            send,
            status=status,
            payload={
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": code, "message": message},
            },
        )


class ProxyRecorderMiddleware:
    """Capture live proxy requests as replay records, audit events, and console decisions."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        policy: str | Path,
        record_out: str | Path | None = None,
        redact_records: bool = True,
        lease_header: str = LEASE_HEADER,
        tunnel_audit: TunnelAuditConfig | None = None,
        topology_audit: Mapping[str, Any] | None = None,
        event_dispatcher: Any = None,
    ) -> None:
        self.app = app
        self.policy = policy
        self.record_out = Path(record_out) if record_out is not None else None
        self.redact_records = redact_records
        self.redaction_config = RedactionConfig()
        self.redaction_config.secret_keys.add(lease_header.lower())
        self.tunnel_audit = tunnel_audit or TunnelAuditConfig()
        self.topology_audit = dict(topology_audit or {})
        self.event_dispatcher = event_dispatcher

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or not self._enabled():
            await self.app(scope, receive, send)
            return

        body, replay_receive = await _capture_body(receive)
        response: dict[str, Any] = {"headers": {}, "body_bytes": 0}

        async def recording_send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                response["status"] = int(message["status"])
                response["headers"] = _headers_to_mapping(message.get("headers", []))
            elif message["type"] == "http.response.body":
                response["body_bytes"] = int(response.get("body_bytes", 0)) + len(message.get("body", b""))
            await send(message)

        replay_context: dict[str, Any] = {}
        replay_state: dict[str, Any] = {}
        if self.record_out is not None:
            state = _ensure_scope_state(scope)
            state["snulbug_replay_context"] = replay_context
            state["snulbug_replay_state"] = replay_state
            try:
                await self.app(scope, replay_receive, recording_send)
            finally:
                state.pop("snulbug_replay_context", None)
                state.pop("snulbug_replay_state", None)
        else:
            await self.app(scope, replay_receive, recording_send)
        if _internal_probe_metadata(scope, body):
            return
        metadata = _record_metadata(scope, tunnel_audit=self.tunnel_audit, topology_audit=self.topology_audit)
        record = build_request_record(
            self.policy,
            _scope_to_record_request(scope, body),
            _trace_result(scope),
            context=replay_context or None,
            state_snapshot=replay_state or None,
            response=response,
            metadata=metadata,
            redact=self.redact_records
            or any(name.lower() == LEASE_RENEWAL_HEADER.encode() for name, _value in scope.get("headers", [])),
            redaction_config=self.redaction_config,
        )
        # Renewal is an audited control operation, not a replayable Lua decision.
        if self.record_out is not None and "lease_renewal" not in metadata:
            append_record(self.record_out, record)
        if self.event_dispatcher is not None:
            audit_event = redact_secrets(record_audit_event(record), self.redaction_config)
            self.event_dispatcher.emit(decision_console_event(record, audit_event=audit_event))

    def _enabled(self) -> bool:
        return self.record_out is not None or self.event_dispatcher is not None


class StreamableHttpEdgeMiddleware:
    """Enforce the MCP Streamable HTTP boundary before Lua/upstream work."""

    def __init__(self, app: ASGIApp, *, config: StreamableHttpEdgeConfig | None = None) -> None:
        self.app = app
        self.config = config or StreamableHttpEdgeConfig()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or not self._targets_endpoint(scope):
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        headers = _headers_to_mapping(scope.get("headers", []))
        origin = _single_header(headers.get("origin"))
        common = {
            "enabled": True,
            "endpoint_path": self.config.endpoint_path,
            "method": method,
            "origin": origin,
            "origin_guard_configured": bool(self.config.allowed_origins),
        }

        if not self._origin_allowed(origin):
            await self._reject(
                scope,
                send,
                status=403,
                reason="Origin is not allowed for this MCP endpoint",
                reason_code="mcp.transport.origin_denied",
                metadata={**common, "allowed": False},
            )
            return

        session_id = _single_header(headers.get("mcp-session-id"))
        modern = protocol_profile(self.config.protocol_version).modern
        if session_id and not modern and not _valid_mcp_session_id(session_id):
            await self._reject(
                scope,
                send,
                status=400,
                reason="MCP-Session-Id is malformed",
                reason_code="mcp.transport.invalid_session_id",
                metadata={**common, "allowed": False, "session_id_present": True},
            )
            return

        if method == "OPTIONS":
            _set_proxy_metadata(scope, {"mcp_transport": {**common, "allowed": True, "preflight": True}})
            await _send_response(
                send,
                status=204,
                headers=self._edge_headers(
                    origin=origin,
                    extra=[
                        (b"content-length", b"0"),
                        (b"access-control-allow-methods", self._allow_header().encode("ascii")),
                        (
                            b"access-control-allow-headers",
                            b"Accept, Authorization, Content-Type, DPoP, Last-Event-ID, MCP-Protocol-Version, "
                            b"MCP-Session-Id, Mcp-Method, Mcp-Name, x-snulbug-lease, x-snulbug-renewal",
                        ),
                    ],
                ),
                body=b"",
            )
            return

        if method == "GET":
            if modern or not self.config.allow_get:
                await self._reject(
                    scope,
                    send,
                    status=405,
                    reason="Streamable HTTP GET/SSE is not enabled on this gateway",
                    reason_code="mcp.transport.get_not_supported",
                    metadata={**common, "allowed": False},
                    allow=True,
                )
                return
            accept = str(_single_header(headers.get("accept")) or "")
            if "text/event-stream" not in accept.lower():
                await self._reject(
                    scope,
                    send,
                    status=406,
                    reason="Streamable HTTP GET requires Accept: text/event-stream",
                    reason_code="mcp.transport.get_accept_required",
                    metadata={**common, "allowed": False, "accept": accept},
                )
                return
            _set_proxy_metadata(
                scope,
                {
                    "mcp_transport": {
                        **common,
                        "allowed": True,
                        "last_event_id_present": bool(_single_header(headers.get("last-event-id"))),
                        "session_id_present": bool(session_id),
                    }
                },
            )
            await self.app(scope, receive, self._versioned_send(send, origin=origin))
            return

        if method == "DELETE":
            if modern or not self.config.allow_delete:
                await self._reject(
                    scope,
                    send,
                    status=405,
                    reason="Streamable HTTP session termination is not enabled on this gateway",
                    reason_code="mcp.transport.delete_not_supported",
                    metadata={**common, "allowed": False},
                    allow=True,
                )
                return
            if self.config.require_session_id and not session_id:
                await self._reject(
                    scope,
                    send,
                    status=400,
                    reason="DELETE requires MCP-Session-Id",
                    reason_code="mcp.transport.session_required",
                    metadata={**common, "allowed": False, "session_id_present": False},
                )
                return
            _set_proxy_metadata(
                scope,
                {"mcp_transport": {**common, "allowed": True, "session_id_present": bool(session_id)}},
            )
            await self.app(scope, receive, self._versioned_send(send, origin=origin))
            return

        if method != "POST":
            await self._reject(
                scope,
                send,
                status=405,
                reason="MCP Streamable HTTP only accepts POST, OPTIONS, and explicitly enabled GET/DELETE",
                reason_code="mcp.transport.method_not_allowed",
                metadata={**common, "allowed": False},
                allow=True,
            )
            return

        protocol = _single_header(headers.get("mcp-protocol-version"))
        if protocol and not modern:
            if protocol != self.config.protocol_version:
                await self._reject(
                    scope,
                    send,
                    status=400,
                    reason=f"Unsupported MCP-Protocol-Version: {protocol}",
                    reason_code="mcp.transport.unsupported_protocol_version",
                    metadata={
                        **common,
                        "allowed": False,
                        "protocol_version": protocol,
                        "supported_protocol_version": self.config.protocol_version,
                    },
                )
                return
        elif not protocol and self.config.require_protocol_version and not modern:
            await self._reject(
                scope,
                send,
                status=400,
                reason="MCP-Protocol-Version is required",
                reason_code="mcp.transport.protocol_version_required",
                metadata={**common, "allowed": False, "supported_protocol_version": self.config.protocol_version},
            )
            return

        accept = str(_single_header(headers.get("accept")) or "")
        accept_lower = accept.lower()
        if self.config.require_accept and (
            "application/json" not in accept_lower or "text/event-stream" not in accept_lower
        ):
            await self._reject(
                scope,
                send,
                status=406,
                reason="POST requires Accept: application/json, text/event-stream",
                reason_code="mcp.transport.accept_required",
                metadata={**common, "allowed": False, "accept": accept},
            )
            return

        content_type = str(_single_header(headers.get("content-type")) or "")
        if self.config.require_content_type and "application/json" not in content_type.lower():
            await self._reject(
                scope,
                send,
                status=415,
                reason="POST requires Content-Type: application/json",
                reason_code="mcp.transport.content_type_required",
                metadata={**common, "allowed": False, "content_type": content_type},
            )
            return

        body: bytes | None = None
        replay_receive = receive
        request: Any = None
        if self.config.require_session_id and not modern:
            body, replay_receive = await _capture_body(receive)
            request = _jsonrpc_request(body, scope)
            initialized = isinstance(request, Mapping) and request.get("method") in {"initialize", LEASE_RENEWAL_METHOD}
            if not initialized and not session_id:
                await self._reject(
                    scope,
                    send,
                    status=400,
                    reason="MCP-Session-Id is required after initialize",
                    reason_code="mcp.transport.session_required",
                    metadata={**common, "allowed": False, "session_id_present": False},
                )
                return

        metadata = {
            **common,
            "allowed": True,
            "accept": accept,
            "content_type": content_type,
            "protocol_version": protocol,
            "supported_protocol_version": self.config.protocol_version,
            "session_id_present": bool(session_id),
        }
        if request is not None and isinstance(request, Mapping):
            metadata["jsonrpc_method"] = request.get("method")
        _set_proxy_metadata(scope, {"mcp_transport": _drop_empty(metadata)})
        await self.app(scope, replay_receive, self._versioned_send(send, origin=origin))

    def _targets_endpoint(self, scope: Scope) -> bool:
        path = str(scope.get("path", "/")).rstrip("/") or "/"
        return path == self.config.endpoint_path

    def _origin_allowed(self, origin: str | None) -> bool:
        if not origin or not self.config.allowed_origins:
            return True
        normalized = _normalize_origin(origin)
        for allowed in self.config.allowed_origins:
            if allowed == "*":
                return True
            if _normalize_origin(allowed) == normalized:
                return True
        return False

    def _allow_header(self) -> str:
        methods = ["POST", "OPTIONS"]
        modern = protocol_profile(self.config.protocol_version).modern
        if self.config.allow_get and not modern:
            methods.append("GET")
        if self.config.allow_delete and not modern:
            methods.append("DELETE")
        return ", ".join(methods)

    def _edge_headers(
        self,
        *,
        origin: str | None,
        extra: Sequence[tuple[bytes, bytes]] = (),
    ) -> list[tuple[bytes, bytes]]:
        headers = [(b"mcp-protocol-version", self.config.protocol_version.encode("ascii"))]
        if origin and self._origin_allowed(origin):
            headers.append((b"access-control-allow-origin", origin.encode("latin-1", errors="ignore")))
            headers.append((b"vary", b"Origin"))
        headers.extend(extra)
        return headers

    def _versioned_send(self, send: Send, *, origin: str | None) -> Send:
        async def wrapped(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                message = dict(message)
                message["headers"] = _merge_headers(headers, self._edge_headers(origin=origin))
            await send(message)

        return wrapped

    async def _reject(
        self,
        scope: Scope,
        send: Send,
        *,
        status: int,
        reason: str,
        reason_code: str,
        metadata: Mapping[str, Any],
        allow: bool = False,
    ) -> None:
        transport_metadata = _drop_empty({**dict(metadata), "reason_code": reason_code})
        _set_proxy_metadata(scope, {"mcp_transport": transport_metadata})
        _attach_proxy_reject_trace(
            scope,
            action="reject",
            status=status,
            body=reason,
            reason=reason,
            reason_code=reason_code,
            context={"mcp_transport": transport_metadata},
        )
        response = _json_response(
            {
                "error": reason,
                "reason_code": reason_code,
            },
            status=status,
        )
        headers = list(response["headers"])
        extras: list[tuple[bytes, bytes]] = []
        origin = str(metadata.get("origin") or "") or None
        if allow:
            extras.append((b"allow", self._allow_header().encode("ascii")))
        headers = _merge_headers(headers, self._edge_headers(origin=origin, extra=extras))
        await _send_response(send, status=response["status"], headers=headers, body=response["body"])


class McpParameterHeadersMiddleware:
    """Check recognized mirrors before Lua; retain binding paths for post-policy rebuilding."""

    def __init__(self, app: ASGIApp, *, store: PolicyStateStore, endpoint: str, max_body_bytes: int):
        self.app, self.store, self.endpoint, self.max_body_bytes = app, store, endpoint, max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or (str(scope.get("path", "/")).rstrip("/") or "/") != self.endpoint
        ):
            await self.app(scope, receive, send)
            return
        request = None
        try:
            body, replay = await _capture_body(receive, max_bytes=self.max_body_bytes)
        except ValueError:
            response = _json_response(
                protocol_error(None, -32600, "MCP request body exceeds the configured limit"), status=413
            )
        else:
            request = _jsonrpc_request(body, scope)
            try:
                bindings = cached_header_bindings(request, self.store)
                params = request.get("params", {}) if isinstance(request, Mapping) else {}
                arguments = params.get("arguments", {}) if isinstance(params, Mapping) else {}
                validate_parameter_headers(_headers_to_mapping(scope.get("headers", [])), arguments, bindings)
            except ValueError as exc:
                response = _json_response(
                    protocol_error(request.get("id") if request else None, -32020, str(exc)), status=400
                )
            else:
                child = dict(scope)
                child[VALIDATED_SCOPE_KEY] = {
                    "tool": params.get("name") if isinstance(params, Mapping) else None,
                    "method": request.get("method") if isinstance(request, Mapping) else None,
                    "bindings": bindings,
                }
                _set_proxy_metadata(child, {"parameter_headers": {"checked": True, "recognized": len(bindings)}})
                await self.app(child, replay, send)
                return
        _set_proxy_metadata(
            scope, {"parameter_headers": {"checked": True, "blocked": True, "reason_code": "mcp.header_mismatch"}}
        )
        _attach_proxy_reject_trace(
            scope,
            action="reject",
            status=response["status"],
            body="MCP header validation failed",
            reason="MCP header validation failed",
            reason_code="mcp.header_mismatch",
        )
        await _send_response(send, status=response["status"], headers=response["headers"], body=response["body"])


class McpProtocolMiddleware:
    """Validate modern dispatch behind the existing auth/Lua layers."""

    def __init__(self, app: ASGIApp, *, config: StreamableHttpEdgeConfig) -> None:
        self.app = app
        self.config = config
        self.profile = protocol_profile(config.protocol_version)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or (str(scope.get("path", "/")).rstrip("/") or "/") != self.config.endpoint_path
        ):
            await self.app(scope, receive, send)
            return
        body, replay_receive = await _capture_body(receive)
        request = _jsonrpc_request(body, scope)
        params = request.get("params") if isinstance(request, Mapping) else None
        meta = params.get("_meta") if isinstance(params, Mapping) else None
        requested = meta.get(PROTOCOL_VERSION_META) if isinstance(meta, Mapping) else None
        if not self.profile.modern:
            if requested and requested != self.profile.version:
                payload = protocol_error(
                    request.get("id"),
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version",
                    requested=requested,
                    supported=[self.profile.version],
                )
            else:
                await self.app(scope, replay_receive, send)
                return
        else:
            if VALIDATED_SCOPE_KEY in scope:
                try:
                    params = request.get("params", {}) if isinstance(request, Mapping) else {}
                    arguments = params.get("arguments", {}) if isinstance(params, Mapping) else {}
                    previous = scope[VALIDATED_SCOPE_KEY]
                    # Pin the schema snapshot validated at ingress across awaits and policy evaluation.
                    bindings = (
                        previous["bindings"]
                        if isinstance(request, Mapping)
                        and request.get("method") == previous["method"] == "tools/call"
                        and isinstance(params, Mapping)
                        and params.get("name") == previous["tool"]
                        else cached_header_bindings(request, self.app.tool_schema_store)
                    )
                    scope["headers"] = rebuild_parameter_headers(
                        scope.get("headers", []),
                        arguments,
                        bindings,
                        previous["bindings"],
                    )
                except ValueError:
                    response = _json_response(
                        protocol_error(
                            request.get("id") if request else None,
                            -32020,
                            "Policy rewrite has invalid mirrored parameters",
                        ),
                        status=400,
                    )
                    _set_proxy_metadata(
                        scope, {"parameter_headers": {"blocked": True, "reason_code": "mcp.header_mismatch"}}
                    )
                    await _send_response(send, status=400, headers=response["headers"], body=response["body"])
                    return
            headers = _headers_to_mapping(scope.get("headers", []))
            payload = validate_modern_request(request, headers, version=self.profile.version)
            if payload is None:
                if request["method"] == "server/discover":
                    payload = {"jsonrpc": "2.0", "id": request["id"], "result": discovery_result(self.profile.version)}
                else:
                    _set_proxy_metadata(
                        scope,
                        {
                            "mcp_protocol": {
                                "version": self.profile.version,
                                "implementation": self.profile.implementation,
                                "method": request["method"],
                                "allowed": True,
                            }
                        },
                    )
                    stream = McpStreamSession(
                        request,
                        send,
                        response_policy=self.app.response_policy,
                        progress_policy=self.app.progress_policy,
                        resource_policy=self.app.resource_policy,
                        auth_expires_at=scope.get(AUTH_EXPIRY_SCOPE_KEY),
                    )
                    scope[STREAM_SCOPE_KEY] = stream
                    try:
                        await stream.run(lambda: self.app(scope, replay_receive, stream.send), receive)
                    finally:
                        _set_proxy_metadata(scope, {"stream": stream.metadata})
                        if stream.mrtr_metadata:
                            _set_proxy_metadata(scope, {"mrtr": stream.mrtr_metadata})
                    return
        error = payload.get("error")
        status = 404 if error and error["code"] == -32601 else 400 if error else 200
        _set_proxy_metadata(
            scope,
            {
                "mcp_protocol": {
                    "version": self.profile.version,
                    "implementation": self.profile.implementation,
                    "method": request.get("method") if isinstance(request, Mapping) else None,
                    "allowed": error is None,
                }
            },
        )
        response = _json_response(payload, status=status)
        await _send_response(send, status=status, headers=response["headers"], body=response["body"])


class ShareContractMiddleware:
    """Expose the approved share contract and attach its digest to runtime metadata."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        contract: Mapping[str, Any],
        metadata: Mapping[str, Any] | None = None,
        path: str = SHARE_CONTRACT_WELL_KNOWN_PATH,
    ) -> None:
        self.app = app
        self.contract = dict(contract)
        self.metadata = dict(metadata or _share_contract_metadata(contract))
        self.summary = _share_contract_summary(self.contract, metadata=self.metadata)
        self.path = path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        _set_proxy_metadata(scope, {"share": self.metadata})
        response = self._metadata_response(scope)
        if response is not None:
            await self._send_metadata_response(scope, send, response)
            return
        await self.app(_with_policy_context(scope, "lua", "share", self.metadata), receive, send)

    def _metadata_response(self, scope: Scope) -> dict[str, Any] | None:
        method = str(scope.get("method", "GET")).upper()
        if method not in {"GET", "HEAD"}:
            return None
        path = str(scope.get("path", "/")).rstrip("/") or "/"
        if path == self.path.rstrip("/"):
            return _json_response(self.contract)
        if path == SHARE_CONTRACT_DIGEST_WELL_KNOWN_PATH:
            digest = str(self.metadata.get("contract_digest") or self.contract.get("binding_digest") or "")
            return _text_response(f"{digest}\n")
        if path == SHARE_SUMMARY_WELL_KNOWN_PATH:
            return _json_response(self.summary)
        if path == SHARE_TRUST_PAGE_PATH:
            return _html_response(_share_contract_trust_page(self.summary, self.contract))
        return None

    async def _send_metadata_response(self, scope: Scope, send: Send, response: Mapping[str, Any]) -> None:
        body = response["body"]
        headers = list(response["headers"])
        if str(scope.get("method", "GET")).upper() == "HEAD":
            body = b""
            headers = _merge_headers(headers, [(b"content-length", b"0")])
        await _send_response(
            send,
            status=response["status"],
            headers=headers,
            body=body,
        )


class CloudflareAccessMiddleware:
    """Require Cloudflare Access origin headers before Lua policy and upstream calls."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        config: CloudflareAccessConfig | None = None,
        context_scope_key: str = "lua",
    ) -> None:
        self.app = app
        self.config = config or CloudflareAccessConfig()
        self.context_scope_key = context_scope_key

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or self.config.mode == "off":
            await self.app(scope, receive, send)
            return

        _ensure_scope_state(scope)
        if self.config.validate_jwt:
            decision = await asyncio.to_thread(evaluate_cloudflare_access, scope, config=self.config)
        else:
            decision = evaluate_cloudflare_access(scope, config=self.config)
        _set_proxy_metadata(scope, {"cloudflare_access": decision.metadata})
        if decision.allowed:
            child_scope = _with_policy_context(
                scope, self.context_scope_key, "auth", _cloudflare_access_auth_context(decision.metadata)
            )
            child_scope["headers"] = _strip_cloudflare_access_credentials(scope.get("headers", []))
            validation = decision.metadata.get("jwt_validation", {})
            if validation.get("valid") is True:
                bound_auth_expiry(child_scope, validation.get("expires_at"))
            await self.app(child_scope, receive, send)
            return

        _attach_proxy_reject_trace(
            scope,
            action="reject",
            status=decision.status,
            body=decision.body.decode("utf-8", errors="replace"),
            reason="request failed Cloudflare Access checks",
            reason_code=str(decision.metadata.get("reason_code", "cloudflare_access.rejected")),
            context={"cloudflare_access": decision.metadata},
        )
        await _send_response(
            send,
            status=decision.status,
            headers=[
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(decision.body)).encode("ascii")),
            ],
            body=decision.body,
        )


class LeaseRenewalMiddleware:
    """Terminate consumer lease renewal at the gateway's existing MCP endpoint."""

    def __init__(
        self, app: ASGIApp, *, config: LeasePolicyConfig, policy: str | Path, endpoint: str, max_body_bytes: int
    ) -> None:
        self.app = app
        self.config = config
        self.policy = Path(policy)
        self.endpoint = endpoint
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope.get("type") != "http"
            or str(scope.get("path", "")).rstrip("/") != self.endpoint
            or scope.get("method") != "POST"
        ):
            await self.app(scope, receive, send)
            return
        try:
            body, replay_receive = await _capture_body(receive, max_bytes=self.max_body_bytes)
        except ValueError:
            response = _json_response({"error": "request body exceeds configured limit"}, status=413)
            await _send_response(send, **response)
            return
        request = _jsonrpc_request(body, scope)
        if not request or request.get("method") != LEASE_RENEWAL_METHOD:
            # Renewal credentials are gateway-only, including when accidentally
            # attached to an ordinary MCP request.
            child_scope = dict(scope)
            child_scope["headers"] = [
                (name, value)
                for name, value in scope.get("headers", [])
                if name.lower() != LEASE_RENEWAL_HEADER.encode()
            ]
            await self.app(child_scope, replay_receive, send)
            return
        params = request.get("params")
        headers = _headers_to_mapping(scope.get("headers", []))
        credential = _single_header(headers.get(LEASE_RENEWAL_HEADER))
        authorization = str(_single_header(headers.get("authorization")) or "")
        bearer = authorization[7:].strip() if authorization.lower().startswith("bearer ") else None
        valid = (
            request.get("jsonrpc") == "2.0"
            and isinstance(request.get("id"), str | int)
            and not isinstance(request.get("id"), bool)
            and isinstance(params, Mapping)
            and set(params) == {"invite_id"}
            and isinstance(params.get("invite_id"), str)
            and 0 < len(params["invite_id"]) <= 128
            and not isinstance(headers.get(LEASE_RENEWAL_HEADER), list)
            and not isinstance(headers.get("authorization"), list)
        )
        result: dict[str, Any] = {"ok": False, "reason_code": "lease.renewal_invalid_request"}
        if valid and self.config.lease_file is None:
            result["reason_code"] = "lease.renewal_unavailable"
        elif valid:
            try:
                result = await asyncio.to_thread(
                    renew_lease,
                    self.config.lease_file,
                    invite_id=params["invite_id"],
                    renewal_token=str(credential or ""),
                    bearer=bearer,
                    auth_context=_mapping(_mapping(scope.get("lua")).get("auth")),
                    policy_capabilities=lambda: [item["id"] for item in compile_lua_file(self.policy).capabilities],
                )
            except (OSError, ValueError, RuntimeError):
                result = {"ok": False, "reason_code": "lease.renewal_unavailable"}
        allowed = result.get("ok") is True
        lease = _mapping(result.get("lease"))
        reason = str(result["reason_code"])
        metadata = {
            "allowed": allowed,
            "reason_code": reason,
            "id": lease.get("id"),
            "invite": lease.get("invite"),
            "renewal": lease.get("renewal"),
        }
        _set_proxy_metadata(scope, {"lease_renewal": metadata})
        _attach_proxy_reject_trace(
            scope,
            action="continue" if allowed else "reject",
            status=200,
            body="",
            reason="consumer lease renewal",
            reason_code=reason,
            context={"lease_renewal": metadata},
        )
        if allowed:
            payload = {
                "jsonrpc": "2.0",
                "id": request["id"],
                "result": {
                    "lease": lease,
                    "headers": {self.config.header: result["token"]},
                    "reason_code": reason,
                },
            }
        else:
            payload = {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {
                    "code": -32602 if not valid else -32000,
                    "message": "Lease renewal denied",
                    "data": {"reason_code": reason},
                },
            }
        response = _json_response(payload)
        response["headers"].extend([(b"cache-control", b"no-store"), (b"pragma", b"no-cache")])
        await _send_response(send, **response)


class LeaseContextMiddleware:
    """Expose non-consuming task lease status to Lua policy context."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        config: LeasePolicyConfig | None = None,
        context_scope_key: str = "lua",
    ) -> None:
        self.app = app
        self.config = config or LeasePolicyConfig()
        self.context_scope_key = context_scope_key

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or self.config.lease_file is None:
            await self.app(scope, receive, send)
            return

        body, replay_receive = await _capture_body(receive)
        request = _jsonrpc_request(body, scope)
        _allowed, lease_metadata = preview_mcp_lease_policy(
            request,
            scope,
            config=self.config,
        )
        lease_context = _lease_context_metadata(lease_metadata)
        _set_proxy_metadata(scope, {"lease_preview": lease_context})

        child_scope = _with_policy_context(scope, self.context_scope_key, "lease", lease_context)
        await self.app(child_scope, replay_receive, send)


class FacadeRouteContextMiddleware:
    """Expose resolved facade route/upstream metadata to Lua policy context."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        facade: McpFacadeProxyApp,
        context_scope_key: str = "lua",
    ) -> None:
        self.app = app
        self.facade = facade
        self.context_scope_key = context_scope_key

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        body, replay_receive = await _capture_body(receive)
        request = _jsonrpc_request(body, scope)
        upstream_context = self.facade.route_context_for_request(request)
        _set_proxy_metadata(scope, {"upstream_preview": upstream_context})

        child_scope = _with_policy_context(scope, self.context_scope_key, "upstream", upstream_context)
        await self.app(child_scope, replay_receive, send)


class McpIntentContextMiddleware:
    """Expose schema-aware MCP tool intent/risk metadata to Lua policy context."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        tool_schema_store: PolicyStateStore | None = None,
        context_scope_key: str = "lua",
    ) -> None:
        self.app = app
        self.tool_schema_store = tool_schema_store
        self.context_scope_key = context_scope_key

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        body, replay_receive = await _capture_body(receive)
        request = _jsonrpc_request(body, scope)
        intent_context = _mcp_intent_context(request, self.tool_schema_store)
        if intent_context:
            _set_proxy_metadata(scope, {"intent": intent_context})
            child_scope = _with_policy_context(scope, self.context_scope_key, "intent", intent_context)
            await self.app(child_scope, replay_receive, send)
            return

        await self.app(scope, replay_receive, send)


class OAuthResourceMiddleware:
    """Require OAuth bearer tokens before Lua policy and upstream calls."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        config: OAuthResourceConfig | None = None,
    ) -> None:
        self.app = app
        self.config = config or OAuthResourceConfig()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or not self.config.enabled:
            await self.app(scope, receive, send)
            return

        if _is_oauth_resource_metadata_request(scope, self.config):
            await self._send_protected_resource_metadata(scope, send)
            return

        body = None
        replay_receive = receive
        if self.config.requires_body:
            body, replay_receive = await _capture_body(receive)

        _ensure_scope_state(scope)
        # Discovery, key refresh, introspection and shared replay checks can all block.
        decision = await asyncio.to_thread(evaluate_oauth_request, scope, config=self.config, body=body)
        auth_metadata = dict(decision.metadata)
        auth_metadata["runtime"] = auth_runtime_summary(self.config)
        if decision.allowed:
            auth_metadata["anti_passthrough"] = _anti_passthrough_metadata(scope, self.config)
        _set_proxy_metadata(scope, {"auth": auth_metadata})
        if decision.allowed:
            child_scope = _with_policy_context(
                scope, "lua", "auth", {**decision.context, "anti_passthrough": auth_metadata["anti_passthrough"]}
            )
            bound_auth_expiry(child_scope, decision.context.get("expires_at"))
            if self.config.strip_authorization_upstream:
                child_scope["headers"] = _strip_authorization_header(scope.get("headers", []))
            await self.app(child_scope, replay_receive, send)
            return

        body = decision.body.decode("utf-8", errors="replace")
        _attach_proxy_reject_trace(
            scope,
            action="challenge",
            status=decision.status,
            body=body,
            reason="request failed OAuth bearer-token checks",
            reason_code=str(decision.metadata.get("reason_code", "oauth.rejected")),
            context={"auth": decision.metadata},
        )
        await _send_response(
            send,
            status=decision.status,
            headers=decision.headers,
            body=decision.body,
        )

    async def _send_protected_resource_metadata(self, scope: Scope, send: Send) -> None:
        payload = protected_resource_metadata(self.config)
        response = _json_response(payload)
        if str(scope.get("method", "GET")).upper() == "HEAD":
            response["body"] = b""
            response["headers"] = _merge_headers(
                response["headers"],
                [(b"content-length", b"0")],
            )
        await _send_response(
            send,
            status=response["status"],
            headers=response["headers"],
            body=response["body"],
        )


class FabricConfigReloadMiddleware:
    """Refresh facade upstream routes from declarative fabric config while serving traffic."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        facade: McpFacadeProxyApp,
        config: str | Path,
        interval: float = 2.0,
        proxy_overrides: Mapping[str, Any] | None = None,
        topology_audit: Mapping[str, Any] | None = None,
        control_state_provider: Any = None,
    ) -> None:
        if interval <= 0:
            raise ValueError("fabric reload interval must be positive")
        self.app = app
        self.facade = facade
        self.config = Path(config)
        self.interval = float(interval)
        self.proxy_overrides = dict(proxy_overrides or {})
        self.topology_audit = dict(topology_audit or {})
        self.control_state_provider = control_state_provider
        self._next_check = 0.0
        self._handled_reload_ids: set[str] = set()
        self._lock: asyncio.Lock | None = None
        self._lock_loop: asyncio.AbstractEventLoop | None = None
        self._last_reload: dict[str, Any] = {
            "ok": True,
            "reloaded": False,
            "config": str(self.config),
            "route_revision": facade.route_revision,
            "route_fingerprint": facade.route_fingerprint,
        }

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") == "http":
            await self._maybe_reload()
            state = _ensure_scope_state(scope)
            if self.topology_audit:
                state["snulbug_topology_audit"] = self.topology_audit
            state["snulbug_fabric_reload"] = dict(self._last_reload)
        await self.app(scope, receive, send)

    async def _maybe_reload(self) -> None:
        now = time.monotonic()
        if now < self._next_check:
            return
        lock = self._lock_for_loop()
        async with lock:
            now = time.monotonic()
            if now < self._next_check:
                return
            self._next_check = now + self.interval
            checked_at = _utc_timestamp()
            previous_reload_ok = bool(self._last_reload.get("ok", True))
            try:
                loaded = await asyncio.to_thread(
                    _load_fabric_reload_config,
                    self.config,
                    self.proxy_overrides,
                    self._load_control_state(),
                )
                # Actions stay active until expiry. Only acknowledge them after a successful reload.
                controls = loaded["operational_controls"]
                active_ids = (
                    set(controls.get("force_reload_ids") or ["anonymous"]) if controls.get("force_reload") else set()
                )
                force = bool(active_ids - self._handled_reload_ids)
                result = await self.facade.reload_upstreams(
                    loaded["upstreams"],
                    reason="control:force_reload" if force else f"config:{self.config}",
                    force=force,
                )
                self._handled_reload_ids = active_ids
                self.topology_audit = loaded["topology_audit"]
                control_events = list(result.get("control_events", []))
                if not previous_reload_ok:
                    control_events.append(
                        make_control_event(
                            EVENT_RELOAD_RECOVERED,
                            time=checked_at,
                            severity="info",
                            reason_code="fabric.reload.recovered",
                            message="fabric config reload recovered",
                            subject={"kind": "fabric_reload", "config": str(self.config)},
                            current={
                                "route_revision": self.facade.route_revision,
                                "route_fingerprint": self.facade.route_fingerprint,
                            },
                        )
                    )
                self._last_reload = {
                    **result,
                    "config": str(self.config),
                    "checked_at": checked_at,
                    "route_revision": self.facade.route_revision,
                    "route_fingerprint": self.facade.route_fingerprint,
                    "summary": loaded["summary"],
                    "operational_controls": loaded["operational_controls"],
                    "control_events": control_events,
                    "event_types": event_types(control_events),
                }
            except Exception as exc:
                control_events = [
                    make_control_event(
                        EVENT_RELOAD_FAILED,
                        time=checked_at,
                        severity="error",
                        reason_code="fabric.reload.failed",
                        message="fabric config reload failed",
                        subject={"kind": "fabric_reload", "config": str(self.config)},
                        current={
                            "route_revision": self.facade.route_revision,
                            "route_fingerprint": self.facade.route_fingerprint,
                        },
                        details={"error": str(exc)},
                    )
                ]
                self._last_reload = {
                    "ok": False,
                    "reloaded": False,
                    "config": str(self.config),
                    "checked_at": checked_at,
                    "error": str(exc),
                    "route_revision": self.facade.route_revision,
                    "route_fingerprint": self.facade.route_fingerprint,
                    "control_events": control_events,
                    "event_types": event_types(control_events),
                }

    def _lock_for_loop(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
        return self._lock

    def _load_control_state(self) -> Mapping[str, Any] | None:
        if self.control_state_provider is None:
            return None
        return self.control_state_provider()


def create_proxy_application(
    upstream: str | None,
    policy: str | Path,
    *,
    upstream_credential: Mapping[str, Any] | None = None,
    upstreams: Sequence[FacadeUpstream | Mapping[str, Any]] | None = None,
    http_routes: Sequence[Mapping[str, Any]] = (),
    state_store: PolicyStateStore | None = None,
    state_limits: StateLimits | None = None,
    trace: bool = True,
    max_body_bytes: int = 64 * 1024,
    timeout: float = 30.0,
    record_out: str | Path | None = None,
    redact_records: bool = True,
    response_max_bytes: int | None = 256 * 1024,
    response_redact_secrets: bool = True,
    response_block_instructions: bool = False,
    server_to_client_request_action: str = "block",
    completion_policy_action: str = "warn",
    progress_policy_action: str = "warn",
    progress_rate_limit: int = 60,
    progress_rate_window_seconds: float = 60.0,
    progress_state_ttl_seconds: float = 3600.0,
    resource_subscription_policy_action: str = "warn",
    resource_subscription_ttl_seconds: float = 3600.0,
    streamable_http_hardening: bool = True,
    streamable_http_endpoint_path: str = "/mcp",
    streamable_http_require_accept: bool = True,
    streamable_http_require_content_type: bool = True,
    streamable_http_require_protocol_version: bool = False,
    streamable_http_protocol_version: str = DEFAULT_MCP_PROTOCOL_VERSION,
    streamable_http_require_session_id: bool = False,
    streamable_http_allow_get: bool = False,
    streamable_http_allow_delete: bool = False,
    streamable_http_allowed_origins: Sequence[str] = (),
    tool_pinning: bool = True,
    tool_pinning_action: str = "block",
    catalog_projection: str = "off",
    schema_validation: bool = True,
    schema_validation_action: str = "block",
    facade_health_routing: bool = False,
    facade_health_failure_threshold: int = 2,
    facade_health_cooldown_seconds: float = 30.0,
    facade_health_exclude_unhealthy: bool = True,
    lease_file: str | Path | None = None,
    lease_required: bool = True,
    lease_header: str = "x-snulbug-lease",
    tunnel_provider: str = "auto",
    tunnel_public_url: str | None = None,
    cloudflare_access: str = "off",
    cloudflare_access_require_jwt: bool = True,
    cloudflare_access_require_email: bool = False,
    cloudflare_access_require_cf_ray: bool = True,
    cloudflare_access_allowed_emails: Sequence[str] = (),
    cloudflare_access_allowed_domains: Sequence[str] = (),
    cloudflare_access_validate_jwt: bool = False,
    cloudflare_access_team_domain: str | None = None,
    cloudflare_access_issuer: str | None = None,
    cloudflare_access_audience: str | None = None,
    cloudflare_access_certs_url: str | None = None,
    cloudflare_access_jwks_cache_seconds: float = 300.0,
    cloudflare_access_jwks_fetch_timeout: float = 5.0,
    cloudflare_access_leeway_seconds: float = 60.0,
    auth_config: Mapping[str, Any] | OAuthResourceConfig | None = None,
    topology_audit: Mapping[str, Any] | None = None,
    share_contract: Mapping[str, Any] | None = None,
    event_sinks: Sequence[Mapping[str, Any]] | None = None,
    event_dispatcher: Any = None,
    fabric_reload_config: str | Path | None = None,
    fabric_reload_interval: float = 2.0,
    fabric_reload_overrides: Mapping[str, Any] | None = None,
    fabric_control_state_provider: Any = None,
    confirm: bool = False,
    confirm_handler: Any = None,
    policy_backoff_config: Mapping[str, Any] | PolicyBackoffConfig | None = None,
) -> ASGIApp:
    """Create an ASGI app that applies Lua policy before proxying to an upstream."""

    if event_dispatcher is None:
        event_dispatcher = build_event_dispatcher(event_sinks=event_sinks)
    effective_state_store = state_store if state_store is not None else MemoryStateStore()
    response_policy = ResponsePolicyConfig(
        max_body_bytes=response_max_bytes,
        redact_secrets=response_redact_secrets,
        block_instruction_like_content=response_block_instructions,
        server_to_client_request_action=server_to_client_request_action,
        tool_pinning=tool_pinning,
        tool_pinning_action=tool_pinning_action,
    )
    completion_policy = CompletionPolicyConfig(action=completion_policy_action)
    progress_policy = ProgressPolicyConfig(
        action=progress_policy_action,
        progress_rate_limit=progress_rate_limit,
        progress_rate_window_seconds=progress_rate_window_seconds,
        state_ttl_seconds=progress_state_ttl_seconds,
    )
    resource_policy = ResourcePolicyConfig(
        action=resource_subscription_policy_action,
        subscription_ttl_seconds=resource_subscription_ttl_seconds,
    )
    schema_policy = SchemaPolicyConfig(
        enabled=schema_validation,
        action=schema_validation_action,
    )
    streamable_http_config = StreamableHttpEdgeConfig(
        enabled=streamable_http_hardening,
        endpoint_path=streamable_http_endpoint_path,
        require_accept=streamable_http_require_accept,
        require_content_type=streamable_http_require_content_type,
        require_protocol_version=streamable_http_require_protocol_version,
        protocol_version=streamable_http_protocol_version,
        require_session_id=streamable_http_require_session_id,
        allow_get=streamable_http_allow_get,
        allow_delete=streamable_http_allow_delete,
        allowed_origins=tuple(str(origin) for origin in streamable_http_allowed_origins),
    )
    facade_health_policy = FacadeHealthPolicy(
        enabled=facade_health_routing,
        failure_threshold=facade_health_failure_threshold,
        cooldown_seconds=facade_health_cooldown_seconds,
        exclude_unhealthy=facade_health_exclude_unhealthy,
    )
    lease_policy = LeasePolicyConfig(
        lease_file=Path(lease_file) if lease_file else None,
        required=lease_required,
        header=lease_header,
    )
    oauth_config = _oauth_resource_config(auth_config)
    if (
        oauth_config.enabled
        and oauth_config.dpop_mode != "off"
        and oauth_config.dpop_replay_cache is None
        and isinstance(effective_state_store, RedisStateStore)
    ):
        oauth_config = replace(oauth_config, dpop_replay_cache=StateDpopReplayCache(effective_state_store))
    catalog_config = CatalogProjectionConfig(projection=catalog_projection)
    proxy = _proxy_app(
        upstream,
        upstream_credential=upstream_credential,
        upstreams=upstreams,
        timeout=timeout,
        response_policy=response_policy,
        completion_policy=completion_policy,
        progress_policy=progress_policy,
        resource_policy=resource_policy,
        protocol_state_store=effective_state_store,
        tool_pin_store=effective_state_store if tool_pinning else None,
        schema_policy=schema_policy,
        tool_schema_store=effective_state_store
        if schema_validation or protocol_profile(streamable_http_protocol_version).modern
        else None,
        lease_policy=lease_policy,
        health_policy=facade_health_policy,
        control_state_provider=fabric_control_state_provider,
        catalog_projection=catalog_config,
        catalog_auth_config=oauth_config,
    )
    facade_proxy = proxy if isinstance(proxy, McpFacadeProxyApp) else None
    lua_config = LuaConfig(
        read_body=True,
        max_body_bytes=max_body_bytes,
        trace=(trace or record_out is not None or event_dispatcher is not None),
    )
    app = LuaMiddleware(
        McpProtocolMiddleware(proxy, config=streamable_http_config),
        Path(policy),
        config=lua_config,
        state_store=effective_state_store,
        state_limits=state_limits,
        confirm_handler=confirm_handler or (ConfirmationBroker(enabled=True) if confirm else None),
        policy_backoff_config=_policy_backoff_config(policy_backoff_config),
    )
    app = McpIntentContextMiddleware(
        app,
        tool_schema_store=effective_state_store if schema_validation else None,
        context_scope_key=lua_config.context_scope_key,
    )
    if protocol_profile(streamable_http_protocol_version).modern:
        app = McpParameterHeadersMiddleware(
            app,
            store=effective_state_store,
            endpoint=streamable_http_config.endpoint_path,
            max_body_bytes=max_body_bytes,
        )
    if facade_proxy is not None:
        app = FacadeRouteContextMiddleware(
            app,
            facade=facade_proxy,
            context_scope_key=lua_config.context_scope_key,
        )
    if lease_policy.lease_file is not None:
        app = LeaseContextMiddleware(
            app,
            config=lease_policy,
            context_scope_key=lua_config.context_scope_key,
        )
    app = LeaseRenewalMiddleware(
        app,
        config=lease_policy,
        policy=policy,
        endpoint=streamable_http_config.endpoint_path,
        max_body_bytes=max_body_bytes,
    )
    if oauth_config.enabled:
        app = OAuthResourceMiddleware(app, config=oauth_config)
    cloudflare_access_config = CloudflareAccessConfig(
        mode=cloudflare_access,
        require_jwt=cloudflare_access_require_jwt,
        require_email=cloudflare_access_require_email,
        require_cf_ray=cloudflare_access_require_cf_ray,
        allowed_emails=cloudflare_access_allowed_emails,
        allowed_domains=cloudflare_access_allowed_domains,
        validate_jwt=cloudflare_access_validate_jwt,
        team_domain=cloudflare_access_team_domain,
        issuer=cloudflare_access_issuer,
        audience=cloudflare_access_audience,
        certs_url=cloudflare_access_certs_url,
        jwks_cache_seconds=cloudflare_access_jwks_cache_seconds,
        jwks_fetch_timeout=cloudflare_access_jwks_fetch_timeout,
        leeway_seconds=cloudflare_access_leeway_seconds,
    )
    if cloudflare_access_config.mode != "off":
        app = CloudflareAccessMiddleware(
            app,
            config=cloudflare_access_config,
            context_scope_key=lua_config.context_scope_key,
        )
    if streamable_http_config.enabled:
        app = StreamableHttpEdgeMiddleware(app, config=streamable_http_config)
    if protocol_profile(streamable_http_protocol_version).modern:
        app = McpCacheMiddleware(
            app, endpoint=streamable_http_config.endpoint_path, metadata_callback=_set_proxy_metadata
        )
    if share_contract is not None:
        app = ShareContractMiddleware(app, contract=share_contract)
    if record_out is not None or event_dispatcher is not None:
        app = ProxyRecorderMiddleware(
            app,
            policy=policy,
            record_out=record_out,
            redact_records=redact_records,
            lease_header=lease_header,
            tunnel_audit=TunnelAuditConfig(provider=tunnel_provider, public_url=tunnel_public_url),
            topology_audit=topology_audit,
            event_dispatcher=event_dispatcher,
        )
    if fabric_reload_config is not None:
        if facade_proxy is None:
            raise ValueError("fabric reload requires facade upstreams")
        app = FabricConfigReloadMiddleware(
            app,
            facade=facade_proxy,
            config=fabric_reload_config,
            interval=fabric_reload_interval,
            proxy_overrides=fabric_reload_overrides,
            topology_audit=topology_audit,
            control_state_provider=fabric_control_state_provider,
        )
    if http_routes:
        app = HttpRoutesMiddleware(
            app,
            http_routes,
            mcp_path=streamable_http_config.endpoint_path,
            timeout=timeout,
            lease_header=lease_header,
            public_url=tunnel_public_url,
        )
    return PublicOriginMiddleware(app, public_url=tunnel_public_url)


def run_proxy(
    *,
    upstream: str | None,
    policy: str | Path,
    upstream_credential: Mapping[str, Any] | None = None,
    upstreams: Sequence[FacadeUpstream | Mapping[str, Any]] | None = None,
    http_routes: Sequence[Mapping[str, Any]] = (),
    host: str = "127.0.0.1",
    port: int = 8080,
    state: str = "memory",
    trace: bool = True,
    max_body_bytes: int = 64 * 1024,
    timeout: float = 30.0,
    record_out: str | Path | None = None,
    redact_records: bool = True,
    response_max_bytes: int | None = 256 * 1024,
    response_redact_secrets: bool = True,
    response_block_instructions: bool = False,
    server_to_client_request_action: str = "block",
    completion_policy_action: str = "warn",
    progress_policy_action: str = "warn",
    progress_rate_limit: int = 60,
    progress_rate_window_seconds: float = 60.0,
    progress_state_ttl_seconds: float = 3600.0,
    resource_subscription_policy_action: str = "warn",
    resource_subscription_ttl_seconds: float = 3600.0,
    streamable_http_hardening: bool = True,
    streamable_http_endpoint_path: str = "/mcp",
    streamable_http_require_accept: bool = True,
    streamable_http_require_content_type: bool = True,
    streamable_http_require_protocol_version: bool = False,
    streamable_http_protocol_version: str = DEFAULT_MCP_PROTOCOL_VERSION,
    streamable_http_require_session_id: bool = False,
    streamable_http_allow_get: bool = False,
    streamable_http_allow_delete: bool = False,
    streamable_http_allowed_origins: Sequence[str] = (),
    tool_pinning: bool = True,
    tool_pinning_action: str = "block",
    catalog_projection: str = "off",
    schema_validation: bool = True,
    schema_validation_action: str = "block",
    facade_health_routing: bool = False,
    facade_health_failure_threshold: int = 2,
    facade_health_cooldown_seconds: float = 30.0,
    facade_health_exclude_unhealthy: bool = True,
    lease_file: str | Path | None = None,
    lease_required: bool = True,
    lease_header: str = "x-snulbug-lease",
    tunnel_provider: str = "auto",
    tunnel_public_url: str | None = None,
    cloudflare_access: str = "off",
    cloudflare_access_require_jwt: bool = True,
    cloudflare_access_require_email: bool = False,
    cloudflare_access_require_cf_ray: bool = True,
    cloudflare_access_allowed_emails: Sequence[str] = (),
    cloudflare_access_allowed_domains: Sequence[str] = (),
    cloudflare_access_validate_jwt: bool = False,
    cloudflare_access_team_domain: str | None = None,
    cloudflare_access_issuer: str | None = None,
    cloudflare_access_audience: str | None = None,
    cloudflare_access_certs_url: str | None = None,
    cloudflare_access_jwks_cache_seconds: float = 300.0,
    cloudflare_access_jwks_fetch_timeout: float = 5.0,
    cloudflare_access_leeway_seconds: float = 60.0,
    auth_config: Mapping[str, Any] | OAuthResourceConfig | None = None,
    topology_audit: Mapping[str, Any] | None = None,
    share_contract: Mapping[str, Any] | None = None,
    event_sinks: Sequence[Mapping[str, Any]] | None = None,
    fabric_reload_config: str | Path | None = None,
    fabric_reload_interval: float = 2.0,
    fabric_reload_overrides: Mapping[str, Any] | None = None,
    fabric_control_state_provider: Any = None,
    confirm: bool = False,
    policy_backoff_config: Mapping[str, Any] | PolicyBackoffConfig | None = None,
    share_runtime: Any = None,
) -> None:
    """Run the reverse proxy with uvicorn."""

    try:
        import uvicorn  # type: ignore[import-not-found]
    except Exception as exc:
        raise RuntimeError("reverse proxy mode requires uvicorn; run `uv sync` from the source repository") from exc

    app = create_proxy_application(
        upstream,
        policy,
        upstream_credential=upstream_credential,
        upstreams=upstreams,
        http_routes=http_routes,
        state_store=_state_store(state),
        trace=trace,
        max_body_bytes=max_body_bytes,
        timeout=timeout,
        record_out=record_out,
        redact_records=redact_records,
        response_max_bytes=response_max_bytes,
        response_redact_secrets=response_redact_secrets,
        response_block_instructions=response_block_instructions,
        server_to_client_request_action=server_to_client_request_action,
        completion_policy_action=completion_policy_action,
        progress_policy_action=progress_policy_action,
        progress_rate_limit=progress_rate_limit,
        progress_rate_window_seconds=progress_rate_window_seconds,
        progress_state_ttl_seconds=progress_state_ttl_seconds,
        resource_subscription_policy_action=resource_subscription_policy_action,
        resource_subscription_ttl_seconds=resource_subscription_ttl_seconds,
        streamable_http_hardening=streamable_http_hardening,
        streamable_http_endpoint_path=streamable_http_endpoint_path,
        streamable_http_require_accept=streamable_http_require_accept,
        streamable_http_require_content_type=streamable_http_require_content_type,
        streamable_http_require_protocol_version=streamable_http_require_protocol_version,
        streamable_http_protocol_version=streamable_http_protocol_version,
        streamable_http_require_session_id=streamable_http_require_session_id,
        streamable_http_allow_get=streamable_http_allow_get,
        streamable_http_allow_delete=streamable_http_allow_delete,
        streamable_http_allowed_origins=streamable_http_allowed_origins,
        tool_pinning=tool_pinning,
        tool_pinning_action=tool_pinning_action,
        catalog_projection=catalog_projection,
        schema_validation=schema_validation,
        schema_validation_action=schema_validation_action,
        facade_health_routing=facade_health_routing,
        facade_health_failure_threshold=facade_health_failure_threshold,
        facade_health_cooldown_seconds=facade_health_cooldown_seconds,
        facade_health_exclude_unhealthy=facade_health_exclude_unhealthy,
        lease_file=lease_file,
        lease_required=lease_required,
        lease_header=lease_header,
        tunnel_provider=tunnel_provider,
        tunnel_public_url=tunnel_public_url,
        cloudflare_access=cloudflare_access,
        cloudflare_access_require_jwt=cloudflare_access_require_jwt,
        cloudflare_access_require_email=cloudflare_access_require_email,
        cloudflare_access_require_cf_ray=cloudflare_access_require_cf_ray,
        cloudflare_access_allowed_emails=cloudflare_access_allowed_emails,
        cloudflare_access_allowed_domains=cloudflare_access_allowed_domains,
        cloudflare_access_validate_jwt=cloudflare_access_validate_jwt,
        cloudflare_access_team_domain=cloudflare_access_team_domain,
        cloudflare_access_issuer=cloudflare_access_issuer,
        cloudflare_access_audience=cloudflare_access_audience,
        cloudflare_access_certs_url=cloudflare_access_certs_url,
        cloudflare_access_jwks_cache_seconds=cloudflare_access_jwks_cache_seconds,
        cloudflare_access_jwks_fetch_timeout=cloudflare_access_jwks_fetch_timeout,
        cloudflare_access_leeway_seconds=cloudflare_access_leeway_seconds,
        auth_config=auth_config,
        topology_audit=topology_audit,
        share_contract=share_contract,
        event_sinks=event_sinks,
        fabric_reload_config=fabric_reload_config,
        fabric_reload_interval=fabric_reload_interval,
        fabric_reload_overrides=fabric_reload_overrides,
        fabric_control_state_provider=fabric_control_state_provider,
        confirm=confirm,
        policy_backoff_config=policy_backoff_config,
    )
    if share_runtime is not None:
        proxy_app = app

        async def managed_app(scope: Scope, receive: Receive, send: Send) -> None:
            await share_runtime.serve(proxy_app, scope, receive, send)

        class ShareServer(uvicorn.Server):
            async def shutdown(self, sockets: Any = None) -> None:
                share_runtime.begin_shutdown()
                await super().shutdown(sockets=sockets)

        server = ShareServer(
            uvicorn.Config(
                managed_app,
                host=host,
                port=port,
                access_log=False,
                timeout_graceful_shutdown=share_runtime.config.graceful_shutdown_timeout,
            )
        )
        try:
            server.run()
            if not server.started:
                raise RuntimeError("share gateway failed to start")
        finally:
            share_runtime.close()
        return
    uvicorn.run(
        app,
        host=host,
        port=port,
        access_log=False,
        timeout_graceful_shutdown=30.0,
    )


def proxy_config_run_kwargs(
    proxy_config: Mapping[str, Any],
    fabric_config: Mapping[str, Any] | None = None,
    *,
    topology_audit: Mapping[str, Any] | None = None,
    share_contract: Mapping[str, Any] | None = None,
    fabric_reload_config: str | Path | None = None,
    fabric_reload_interval: float = 2.0,
    fabric_reload_overrides: Mapping[str, Any] | None = None,
    fabric_control_state_provider: Any = None,
) -> dict[str, Any]:
    """Expand a normalized MCP proxy config into run_proxy keyword arguments."""

    effective_fabric_config = dict(fabric_config or {})
    effective_fabric_config["proxy"] = proxy_config
    effective_topology_audit = topology_audit or build_fabric_audit_metadata(effective_fabric_config)
    return {
        "upstream": proxy_config["upstream"],
        "upstream_credential": proxy_config.get("upstream_credential"),
        "upstreams": proxy_config["upstreams"],
        "http_routes": proxy_config.get("http_routes", []),
        "policy": proxy_config["policy"],
        "host": proxy_config["host"],
        "port": proxy_config["port"],
        "state": proxy_config["state"],
        "trace": proxy_config["trace"],
        "max_body_bytes": proxy_config["max_body_bytes"],
        "timeout": proxy_config["timeout"],
        "record_out": proxy_config["record_out"],
        "redact_records": proxy_config["redact_records"],
        "confirm": proxy_config["confirm"],
        "response_max_bytes": proxy_config["response_max_bytes"],
        "response_redact_secrets": proxy_config["response_redact_secrets"],
        "response_block_instructions": proxy_config["response_block_instructions"],
        "server_to_client_request_action": proxy_config["server_to_client_request_action"],
        "completion_policy_action": proxy_config["completion_policy_action"],
        "progress_policy_action": proxy_config["progress_policy_action"],
        "progress_rate_limit": proxy_config["progress_rate_limit"],
        "progress_rate_window_seconds": proxy_config["progress_rate_window_seconds"],
        "progress_state_ttl_seconds": proxy_config["progress_state_ttl_seconds"],
        "resource_subscription_policy_action": proxy_config["resource_subscription_policy_action"],
        "resource_subscription_ttl_seconds": proxy_config["resource_subscription_ttl_seconds"],
        "streamable_http_hardening": proxy_config["streamable_http_hardening"],
        "streamable_http_endpoint_path": proxy_config["streamable_http_endpoint_path"],
        "streamable_http_require_accept": proxy_config["streamable_http_require_accept"],
        "streamable_http_require_content_type": proxy_config["streamable_http_require_content_type"],
        "streamable_http_require_protocol_version": proxy_config["streamable_http_require_protocol_version"],
        "streamable_http_protocol_version": proxy_config["streamable_http_protocol_version"],
        "streamable_http_require_session_id": proxy_config["streamable_http_require_session_id"],
        "streamable_http_allow_get": proxy_config["streamable_http_allow_get"],
        "streamable_http_allow_delete": proxy_config["streamable_http_allow_delete"],
        "streamable_http_allowed_origins": proxy_config["streamable_http_allowed_origins"],
        "tool_pinning": proxy_config["tool_pinning"],
        "tool_pinning_action": proxy_config["tool_pinning_action"],
        "catalog_projection": proxy_config["catalog_projection"],
        "schema_validation": proxy_config["schema_validation"],
        "schema_validation_action": proxy_config["schema_validation_action"],
        "facade_health_routing": proxy_config["facade_health_routing"],
        "facade_health_failure_threshold": proxy_config["facade_health_failure_threshold"],
        "facade_health_cooldown_seconds": proxy_config["facade_health_cooldown_seconds"],
        "facade_health_exclude_unhealthy": proxy_config["facade_health_exclude_unhealthy"],
        "lease_file": proxy_config["lease_file"],
        "lease_required": proxy_config["lease_required"],
        "lease_header": proxy_config["lease_header"],
        "tunnel_provider": proxy_config["tunnel_provider"],
        "tunnel_public_url": proxy_config["tunnel_public_url"],
        "cloudflare_access": proxy_config["cloudflare_access"],
        "cloudflare_access_require_jwt": proxy_config["cloudflare_access_require_jwt"],
        "cloudflare_access_require_email": proxy_config["cloudflare_access_require_email"],
        "cloudflare_access_require_cf_ray": proxy_config["cloudflare_access_require_cf_ray"],
        "cloudflare_access_allowed_emails": proxy_config["cloudflare_access_allowed_emails"],
        "cloudflare_access_allowed_domains": proxy_config["cloudflare_access_allowed_domains"],
        "cloudflare_access_validate_jwt": proxy_config["cloudflare_access_validate_jwt"],
        "cloudflare_access_team_domain": proxy_config["cloudflare_access_team_domain"],
        "cloudflare_access_issuer": proxy_config["cloudflare_access_issuer"],
        "cloudflare_access_audience": proxy_config["cloudflare_access_audience"],
        "cloudflare_access_certs_url": proxy_config["cloudflare_access_certs_url"],
        "cloudflare_access_jwks_cache_seconds": proxy_config["cloudflare_access_jwks_cache_seconds"],
        "cloudflare_access_jwks_fetch_timeout": proxy_config["cloudflare_access_jwks_fetch_timeout"],
        "cloudflare_access_leeway_seconds": proxy_config["cloudflare_access_leeway_seconds"],
        "auth_config": proxy_config.get("auth", {}),
        "topology_audit": effective_topology_audit,
        "share_contract": share_contract,
        "event_sinks": proxy_config["event_sinks"],
        "policy_backoff_config": proxy_config.get("policy_backoff", {}),
        "fabric_reload_config": fabric_reload_config,
        "fabric_reload_interval": fabric_reload_interval,
        "fabric_reload_overrides": fabric_reload_overrides,
        "fabric_control_state_provider": fabric_control_state_provider,
    }


def run_mcp_proxy_config(
    proxy_config: Mapping[str, Any],
    fabric_config: Mapping[str, Any] | None = None,
    *,
    runner: Any = None,
    topology_audit: Mapping[str, Any] | None = None,
    share_contract: Mapping[str, Any] | None = None,
    fabric_reload_config: str | Path | None = None,
    fabric_reload_interval: float = 2.0,
    fabric_reload_overrides: Mapping[str, Any] | None = None,
    fabric_control_state_provider: Any = None,
    share_runtime: Any = None,
) -> None:
    """Run an MCP proxy from normalized config."""

    proxy_runner = runner or run_proxy
    kwargs = proxy_config_run_kwargs(
        proxy_config,
        fabric_config,
        topology_audit=topology_audit,
        share_contract=share_contract,
        fabric_reload_config=fabric_reload_config,
        fabric_reload_interval=fabric_reload_interval,
        fabric_reload_overrides=fabric_reload_overrides,
        fabric_control_state_provider=fabric_control_state_provider,
    )
    if share_runtime is not None:
        kwargs["share_runtime"] = share_runtime
    proxy_runner(**kwargs)


def _proxy_app(
    upstream: str | None,
    *,
    upstream_credential: Mapping[str, Any] | None,
    upstreams: Sequence[FacadeUpstream | Mapping[str, Any]] | None,
    timeout: float,
    response_policy: ResponsePolicyConfig,
    completion_policy: CompletionPolicyConfig,
    progress_policy: ProgressPolicyConfig,
    resource_policy: ResourcePolicyConfig,
    protocol_state_store: PolicyStateStore,
    tool_pin_store: PolicyStateStore | None,
    schema_policy: SchemaPolicyConfig,
    tool_schema_store: PolicyStateStore | None,
    lease_policy: LeasePolicyConfig,
    health_policy: FacadeHealthPolicy,
    control_state_provider: Any = None,
    catalog_projection: CatalogProjectionConfig | None = None,
    catalog_auth_config: Mapping[str, Any] | OAuthResourceConfig | None = None,
) -> ASGIApp:
    if upstreams:
        return McpFacadeProxyApp(
            upstreams,
            timeout=timeout,
            response_policy=response_policy,
            completion_policy=completion_policy,
            progress_policy=progress_policy,
            resource_policy=resource_policy,
            protocol_state_store=protocol_state_store,
            tool_pin_store=tool_pin_store,
            schema_policy=schema_policy,
            tool_schema_store=tool_schema_store,
            lease_policy=lease_policy,
            health_policy=health_policy,
            control_state_provider=control_state_provider,
            catalog_projection=catalog_projection,
            catalog_auth_config=catalog_auth_config,
        )
    if upstream is None:
        raise ValueError("upstream is required unless facade upstreams are configured")
    return ReverseProxyApp(
        upstream,
        timeout=timeout,
        upstream_credential=upstream_credential,
        response_policy=response_policy,
        completion_policy=completion_policy,
        progress_policy=progress_policy,
        resource_policy=resource_policy,
        protocol_state_store=protocol_state_store,
        tool_pin_store=tool_pin_store,
        schema_policy=schema_policy,
        tool_schema_store=tool_schema_store,
        lease_policy=lease_policy,
        catalog_projection=catalog_projection,
        catalog_auth_config=catalog_auth_config,
    )


def _oauth_resource_config(value: Mapping[str, Any] | OAuthResourceConfig | None) -> OAuthResourceConfig:
    if isinstance(value, OAuthResourceConfig):
        return value
    normalized = normalize_mcp_auth_config(value or {})
    return _oauth_resource_config_from_normalized(normalized)


def _policy_backoff_config(value: Mapping[str, Any] | PolicyBackoffConfig | None) -> PolicyBackoffConfig:
    if isinstance(value, PolicyBackoffConfig):
        return value
    config = dict(value or {})
    defaults = PolicyBackoffConfig()
    return PolicyBackoffConfig(
        enabled=bool(config.get("enabled", defaults.enabled)),
        base_seconds=float(config.get("base_seconds", defaults.base_seconds)),
        factor=float(config.get("factor", defaults.factor)),
        max_seconds=float(config.get("max_seconds", defaults.max_seconds)),
        window_seconds=float(config.get("window_seconds", defaults.window_seconds)),
        jitter=bool(config.get("jitter", defaults.jitter)),
        status=int(config.get("status", defaults.status)),
        reason_codes=tuple(str(item) for item in config.get("reason_codes", defaults.reason_codes)),
        exclude_reason_codes=tuple(
            str(item) for item in config.get("exclude_reason_codes", defaults.exclude_reason_codes)
        ),
        key_fields=tuple(str(item) for item in config.get("key_fields", defaults.key_fields)),
    )


def _oauth_resource_config_from_normalized(normalized: Mapping[str, Any]) -> OAuthResourceConfig:
    return OAuthResourceConfig(
        mode=normalized["mode"],
        resource=normalized["resource"],
        resource_aliases=tuple(normalized["resource_aliases"]),
        issuer=normalized["issuer"],
        authorization_servers=tuple(normalized["authorization_servers"]),
        audience=normalized["audience"],
        audiences=tuple(normalized["audiences"]),
        required_scopes=tuple(normalized["required_scopes"]),
        scopes_supported=tuple(normalized["scopes_supported"]),
        jwks_path=normalized["jwks_path"],
        jwks_url=normalized["jwks_url"],
        jwks_cache_seconds=normalized["jwks_cache_seconds"],
        jwks_fetch_timeout=normalized["jwks_fetch_timeout"],
        issuer_metadata_url=normalized["issuer_metadata_url"],
        issuer_discovery=normalized["issuer_discovery"],
        token_validation=normalized["token_validation"],
        introspection_endpoint=normalized["introspection_endpoint"],
        introspection_client_id=normalized["introspection_client_id"],
        introspection_client_secret_env=normalized["introspection_client_secret_env"],
        introspection_cache_seconds=normalized["introspection_cache_seconds"],
        introspection_fetch_timeout=normalized["introspection_fetch_timeout"],
        resource_metadata_url=normalized["resource_metadata_url"],
        realm=normalized["realm"],
        leeway_seconds=normalized["leeway_seconds"],
        strip_authorization_upstream=normalized["strip_authorization_upstream"],
        dpop_mode=normalized["dpop_mode"],
        dpop_signing_alg_values_supported=tuple(normalized["dpop_signing_alg_values_supported"]),
        dpop_proof_max_age_seconds=normalized["dpop_proof_max_age_seconds"],
        dpop_replay_cache_max_entries=normalized["dpop_replay_cache_max_entries"],
        scope_map={scope: tuple(selectors) for scope, selectors in normalized["scope_map"].items()},
        claim_policy=normalized["claim_policy"],
        required_claims={claim: tuple(values) for claim, values in normalized.get("required_claims", {}).items()},
        profile_id=normalized.get("id") if isinstance(normalized.get("id"), str) else None,
        profiles=tuple(_oauth_resource_config_from_normalized(profile) for profile in normalized.get("issuers", [])),
    )


def _build_facade_route_table(
    upstreams: Sequence[FacadeUpstream | Mapping[str, Any]],
    *,
    timeout: float,
    revision: int,
) -> FacadeRouteTable:
    coerced = tuple(_coerce_facade_upstream(upstream) for upstream in upstreams)
    if not coerced:
        raise ValueError("facade mode requires at least one upstream")
    parsed: dict[str, SplitResult] = {}
    bridges: dict[str, ManagedHolepunchBridge] = {}
    stdio_clients: dict[str, ManagedStdioMcpClient] = {}
    for upstream in coerced:
        transport = get_upstream_transport(upstream.transport)
        http_target = transport.http_target(upstream)
        if http_target is not None:
            parsed[upstream.name] = _parse_upstream(http_target.url)
        bridge = transport.bridge(upstream, timeout=timeout)
        if bridge is not None:
            bridges[upstream.name] = ManagedHolepunchBridge(
                bridge.command,
                bridge.args,
                url=bridge.url,
                cwd=bridge.cwd,
                env=bridge.env,
                ready_timeout=bridge.ready_timeout,
                probe_timeout=bridge.probe_timeout,
            )
        stdio_client = transport.stdio_client(upstream, timeout=timeout)
        if stdio_client is not None:
            stdio_clients[upstream.name] = ManagedStdioMcpClient(
                stdio_client.command,
                stdio_client.args,
                cwd=stdio_client.cwd,
                env=stdio_client.env,
                timeout=timeout,
            )
    default = next((upstream for upstream in coerced if upstream.default), coerced[0])
    prefixes = tuple(sorted(coerced, key=lambda upstream: len(upstream.tool_prefix), reverse=True))
    return FacadeRouteTable(
        upstreams=coerced,
        parsed=parsed,
        bridges=bridges,
        stdio_clients=stdio_clients,
        default=default,
        prefixes=prefixes,
        fingerprint=_facade_upstreams_fingerprint(coerced),
        revision=revision,
    )


def _load_fabric_reload_config(
    config: Path,
    proxy_overrides: Mapping[str, Any],
    control_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    proxy_config = load_mcp_proxy_config(config)
    if proxy_overrides:
        proxy_config = merge_mcp_proxy_config(proxy_config, proxy_overrides)
    fabric_config = load_mcp_fabric_config(config)
    fabric_config["proxy"] = proxy_config
    topology_audit = build_fabric_audit_metadata(fabric_config)
    operational_controls = summarize_fabric_control_state(control_state)
    return {
        "upstreams": proxy_config["upstreams"],
        "topology_audit": topology_audit,
        "summary": topology_audit.get("summary", {}),
        "operational_controls": operational_controls,
    }


def _facade_upstreams_fingerprint(upstreams: Sequence[FacadeUpstream]) -> str:
    payload = [_facade_upstream_reload_fingerprint(upstream) for upstream in upstreams]
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _facade_upstream_reload_fingerprint(upstream: FacadeUpstream) -> dict[str, Any]:
    return {
        "name": upstream.name,
        "tool_prefix": upstream.tool_prefix,
        "default": upstream.default,
        "transport": upstream.transport,
        "transport_config": _copy_jsonish(upstream.transport_config or {}),
        **dict(get_upstream_transport(upstream.transport).fingerprint(upstream)),
        "manifest": str(upstream.manifest) if upstream.manifest is not None else None,
        "manifest_required": upstream.manifest_required,
        "manifest_key_id": upstream.manifest_key_id,
        "manifest_identity": upstream.manifest_identity,
        "manifest_metadata": _copy_jsonish(upstream.manifest_metadata or {}),
        "credential": credential_metadata(upstream.credential),
    }


def _health_upstream_fingerprint(upstream: FacadeUpstream) -> str:
    payload = _facade_upstream_reload_fingerprint(upstream)
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _utc_timestamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _copy_jsonish(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _copy_jsonish(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [_copy_jsonish(item) for item in value]
    if isinstance(value, tuple):
        return [_copy_jsonish(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    return value


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _catalog_auth_context(scope: Scope) -> dict[str, Any]:
    lua_context = scope.get("lua")
    if isinstance(lua_context, Mapping) and isinstance(lua_context.get("auth"), Mapping):
        return dict(lua_context["auth"])
    state = scope.get("state")
    proxy_metadata = state.get("snulbug_proxy") if isinstance(state, Mapping) else {}
    if isinstance(proxy_metadata, Mapping) and isinstance(proxy_metadata.get("auth"), Mapping):
        return dict(proxy_metadata["auth"])
    return {}


def _catalog_auth_config(value: Mapping[str, Any] | OAuthResourceConfig | None) -> dict[str, Any]:
    if not isinstance(value, OAuthResourceConfig):
        return dict(value or {})
    return {
        "scope_map": {scope: list(selectors) for scope, selectors in value.mapped_scopes.items()},
        "claim_policy": _copy_jsonish(value.claim_policy or {}),
        "profiles": {
            str(profile.profile_id): {
                "scope_map": {scope: list(selectors) for scope, selectors in profile.mapped_scopes.items()},
                "claim_policy": _copy_jsonish(profile.claim_policy or {}),
            }
            for profile in value.profiles
            if profile.profile_id
        },
    }


def _with_policy_context(scope: Scope, scope_key: str, key: str, value: Mapping[str, Any]) -> Scope:
    # Replay only proxy-generated inputs, never host ASGI context or the policy's output.
    context = dict(_mapping(scope.get(scope_key)))
    replay = _mapping(scope.get("state")).get("snulbug_replay_context")
    for target in (context, replay):
        if isinstance(target, dict):
            target[key] = _merge_lua_auth_context(_mapping(target.get(key)), value) if key == "auth" else value
    return {**scope, scope_key: context}


def _merge_lua_auth_context(existing: Mapping[str, Any], incoming: Mapping[str, Any]) -> dict[str, Any]:
    merged = {**dict(existing), **dict(incoming)}
    provider = {
        **dict(_mapping(existing.get("provider"))),
        **dict(_mapping(incoming.get("provider"))),
    }
    if provider:
        merged["provider"] = provider
    return _drop_empty(merged)


def _cloudflare_access_auth_context(metadata: Mapping[str, Any]) -> dict[str, Any]:
    jwt_validation = _mapping(metadata.get("jwt_validation"))
    provider_context = _drop_empty(
        {
            "enabled": metadata.get("enabled"),
            "mode": metadata.get("mode"),
            "allowed": metadata.get("allowed"),
            "reason_code": metadata.get("reason_code"),
            "jwt_validated": metadata.get("jwt_validated"),
            "jwt_subject": jwt_validation.get("subject"),
            "jwt_type": jwt_validation.get("type"),
            "email": metadata.get("email"),
            "email_source": metadata.get("email_source"),
            "email_domain": metadata.get("email_domain"),
            "groups": metadata.get("groups"),
            "service_token_present": metadata.get("service_token_present"),
            "cf_ray": metadata.get("cf_ray"),
        }
    )
    auth_context: dict[str, Any] = {"provider": {"cloudflare_access": provider_context}}
    if metadata.get("email"):
        auth_context["email"] = metadata.get("email")
    if metadata.get("groups"):
        auth_context["groups"] = metadata.get("groups")
    return _drop_empty(auth_context)


def _state_store(value: str) -> PolicyStateStore | None:
    if value == "none":
        return None
    if value == "memory":
        return MemoryStateStore()
    if value.startswith("sqlite:"):
        return SQLiteStateStore(value.removeprefix("sqlite:"))
    if value.startswith(("redis://", "rediss://")):
        return RedisStateStore(value)
    if value.startswith("redis:"):
        url = value.removeprefix("redis:") or None
        return RedisStateStore(url)
    raise ValueError("state must be 'memory', 'none', 'sqlite:/path/to/state.sqlite3', or 'redis://host/db'")


def _schema_metadata(
    request_metadata: Mapping[str, Any],
    observe_metadata: Mapping[str, Any],
    response_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    merged = dict(request_metadata)
    if observe_metadata.get("observed") or observe_metadata.get("json_error"):
        merged["tools_list"] = dict(observe_metadata)
    if response_metadata and (
        response_metadata.get("checked")
        or response_metadata.get("blocked")
        or response_metadata.get("json_error")
        or response_metadata.get("reason_code")
    ):
        merged["tool_result"] = dict(response_metadata)
    return merged


def _completion_policy_metadata(metadata: Mapping[str, Any]) -> dict[str, Any]:
    return {"completion_policy": dict(metadata)} if metadata.get("checked") else {}


def _progress_policy_metadata(
    request_metadata: Mapping[str, Any],
    response_metadata: Mapping[str, Any],
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if request_metadata.get("checked") or request_metadata.get("request") or request_metadata.get("tracked_request"):
        merged["request"] = dict(request_metadata)
    if response_metadata.get("checked") or response_metadata.get("json_error"):
        merged["response"] = dict(response_metadata)
    return {"protocol_policy": merged} if merged else {}


def _resource_policy_metadata(
    request_metadata: Mapping[str, Any],
    response_metadata: Mapping[str, Any],
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if request_metadata.get("checked") or request_metadata.get("request"):
        merged["request"] = dict(request_metadata)
    if response_metadata.get("checked") or response_metadata.get("json_error"):
        merged["response"] = dict(response_metadata)
    return {"resource_policy": merged} if merged else {}


def _lease_context_metadata(metadata: Mapping[str, Any]) -> dict[str, Any]:
    return _drop_empty(
        {
            "enabled": metadata.get("enabled"),
            "required": metadata.get("required"),
            "header": metadata.get("header"),
            "checked": metadata.get("checked"),
            "method": metadata.get("method"),
            "skipped": metadata.get("skipped"),
            "reason_code": metadata.get("reason_code"),
            "blocked": metadata.get("blocked"),
            "allowed": metadata.get("allowed"),
            "id": metadata.get("id"),
            "task": metadata.get("task"),
            "expires_at": metadata.get("expires_at"),
            "use_count": metadata.get("use_count"),
            "max_calls": metadata.get("max_calls"),
            "capabilities": metadata.get("capabilities"),
            "last_used_at": metadata.get("last_used_at"),
            "tool": metadata.get("tool"),
            "path": metadata.get("path"),
            "host": metadata.get("host"),
            "command": metadata.get("command"),
            "auth_bound": metadata.get("auth_bound"),
            "auth": metadata.get("auth"),
            "auth_subject": metadata.get("auth_subject"),
            "auth_issuer": metadata.get("auth_issuer"),
            "auth_tenant": metadata.get("auth_tenant"),
            "auth_client_id": metadata.get("auth_client_id"),
            "auth_groups": metadata.get("auth_groups"),
            "auth_profile_id": metadata.get("auth_profile_id"),
            "preview": metadata.get("consume") is False,
        }
    )


def _composed_access_metadata(scope: Scope, *, lease: Mapping[str, Any] | None = None) -> dict[str, Any]:
    state = scope.get("state")
    proxy_metadata = state.get("snulbug_proxy") if isinstance(state, Mapping) else {}
    proxy_metadata = proxy_metadata if isinstance(proxy_metadata, Mapping) else {}
    auth = _mapping(proxy_metadata.get("auth"))
    lease_metadata = _mapping(lease or proxy_metadata.get("lease") or proxy_metadata.get("lease_preview"))
    trace = _trace_result(scope)
    decision = _mapping(trace.get("decision"))

    oauth_enabled = auth.get("enabled") is True
    oauth_allowed = None if not oauth_enabled else auth.get("allowed") is True
    scope_map = _mapping(auth.get("scope_map"))
    scope_map_enabled = scope_map.get("enabled") is True
    scope_allowed = None if not scope_map_enabled else scope_map.get("allowed") is True
    claim_policy = _mapping(auth.get("claim_policy"))
    claim_policy_enabled = claim_policy.get("enabled") is True
    claim_policy_allowed = None if not claim_policy_enabled else claim_policy.get("allowed") is True
    lease_enabled = lease_metadata.get("enabled") is True
    lease_required = lease_metadata.get("required") is True
    lease_required_for_request = lease_required and lease_metadata.get("method") == "tools/call"
    if lease_enabled and lease_metadata.get("checked"):
        lease_allowed = lease_metadata.get("allowed") is True
    else:
        lease_allowed = None
    lease_presented_rejected = lease_enabled and lease_metadata.get("checked") is True and lease_allowed is False
    lua_action = decision.get("action") or trace.get("action")
    lua_allowed = policy_result_allowed(trace)

    allowed = (
        (not oauth_enabled or oauth_allowed is True)
        and (not scope_map_enabled or scope_allowed is True)
        and (not claim_policy_enabled or claim_policy_allowed is True)
        and not lease_presented_rejected
        and (not lease_required_for_request or lease_allowed is True)
        and lua_allowed
    )
    reason_code = "access.allowed"
    if oauth_enabled and oauth_allowed is not True:
        reason_code = str(auth.get("reason_code") or "oauth.rejected")
    elif scope_map_enabled and scope_allowed is not True:
        reason_code = str(scope_map.get("reason_code") or "oauth.scope_map_denied")
    elif claim_policy_enabled and claim_policy_allowed is not True:
        reason_code = str(claim_policy.get("reason_code") or "oauth.claim_policy_denied")
    elif lease_presented_rejected:
        reason_code = str(lease_metadata.get("reason_code") or "lease.rejected")
    elif lease_required_for_request and lease_allowed is not True:
        reason_code = str(lease_metadata.get("reason_code") or "lease.required")
    elif not lua_allowed and lua_action == "rate_limit":
        reason_code = "lua.rate_limit_exceeded"
    elif not lua_allowed:
        reason_code = str(decision.get("reason_code") or "lua.rejected")
    elif oauth_enabled and lease_required_for_request:
        reason_code = "access.oauth_scope_lease_lua_allowed"

    return _drop_empty(
        {
            "model": "oauth_scope_lease_lua",
            "allowed": allowed,
            "reason_code": reason_code,
            "auth": _drop_empty(
                {
                    "enabled": oauth_enabled,
                    "allowed": oauth_allowed,
                    "profile_id": auth.get("profile_id"),
                    "subject": auth.get("subject"),
                    "issuer": auth.get("issuer"),
                    "client_id": auth.get("client_id"),
                    "email": auth.get("email"),
                    "tenant": auth.get("tenant"),
                    "groups": auth.get("groups"),
                    "reason_code": auth.get("reason_code"),
                    "scope_match": auth.get("scope_match"),
                }
            ),
            "scope": _drop_empty(
                {
                    "enabled": scope_map_enabled,
                    "allowed": scope_allowed,
                    "matched_scope": scope_map.get("matched_scope"),
                    "matched_selector": scope_map.get("matched_selector"),
                    "matched_request_selector": scope_map.get("matched_request_selector"),
                    "reason_code": scope_map.get("reason_code"),
                }
            ),
            "claim_policy": _drop_empty(
                {
                    "enabled": claim_policy_enabled,
                    "allowed": claim_policy_allowed,
                    "matched_rule": claim_policy.get("matched_rule"),
                    "matched_tool": claim_policy.get("matched_tool"),
                    "reason_code": claim_policy.get("reason_code"),
                }
            ),
            "lease": _drop_empty(
                {
                    "enabled": lease_enabled,
                    "required": lease_required,
                    "required_for_request": lease_required_for_request,
                    "checked": lease_metadata.get("checked"),
                    "allowed": lease_allowed,
                    "id": lease_metadata.get("id"),
                    "task": lease_metadata.get("task"),
                    "tool": lease_metadata.get("tool"),
                    "invite": lease_metadata.get("invite"),
                    "auth_bound": lease_metadata.get("auth_bound"),
                    "auth": lease_metadata.get("auth"),
                    "reason_code": lease_metadata.get("reason_code"),
                }
            ),
            "lua": _drop_empty(
                {
                    "allowed": lua_allowed,
                    "action": lua_action,
                    "reason_code": decision.get("reason_code"),
                }
            ),
        }
    )


def _coerce_facade_upstream(upstream: FacadeUpstream | Mapping[str, Any]) -> FacadeUpstream:
    if isinstance(upstream, FacadeUpstream):
        return upstream
    name = upstream.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("facade upstream name must be a non-empty string")
    transport_plugin = get_upstream_transport(
        upstream.get("transport") or ("stdio" if upstream.get("command") else "http")
    )
    transport = transport_plugin.normalized_type
    transport_fields = transport_plugin.normalize_runtime(upstream, field=f"facade upstream {name!r}")
    url = transport_fields.get("url")
    command = transport_fields.get("command")
    peer = transport_fields.get("peer")
    local_port = transport_fields.get("local_port")
    bridge_config = transport_fields.get("bridge_config")
    bridge_command = transport_fields.get("bridge_command")
    bridge_args = transport_fields.get("bridge_args", ())
    bridge_cwd = transport_fields.get("bridge_cwd")
    bridge_env = transport_fields.get("bridge_env")
    bridge_private = transport_fields.get("bridge_private", True)
    bridge_ready_timeout = transport_fields.get("bridge_ready_timeout", 10.0)
    tool_prefix = upstream.get("tool_prefix", f"{name}.")
    if not isinstance(tool_prefix, str) or not tool_prefix:
        raise ValueError(f"facade upstream {name!r} tool_prefix must be a non-empty string")
    args = transport_fields.get("args", [])
    cwd = transport_fields.get("cwd")
    env = transport_fields.get("env")
    credential = upstream.get("credential")
    if credential is not None:
        credential = normalize_upstream_credential(credential, field=f"facade upstream {name!r} credential")
    transport_config = transport_fields.get("transport_config", upstream.get("transport_config"))
    if transport_config is not None and not isinstance(transport_config, Mapping):
        raise ValueError(f"facade upstream {name!r} transport_config must be a table")
    manifest = upstream.get("manifest", upstream.get("manifest_path"))
    if manifest is not None and not isinstance(manifest, str | Path):
        raise ValueError(f"facade upstream {name!r} manifest must be a string path")
    manifest_secret_env = upstream.get("manifest_secret_env")
    manifest_secret = upstream.get("manifest_secret")
    manifest_key_id = upstream.get("manifest_key_id")
    manifest_identity = upstream.get("manifest_identity")
    for manifest_field, manifest_value in (
        ("manifest_secret_env", manifest_secret_env),
        ("manifest_secret", manifest_secret),
        ("manifest_key_id", manifest_key_id),
        ("manifest_identity", manifest_identity),
    ):
        if manifest_value is not None and not isinstance(manifest_value, str):
            raise ValueError(f"facade upstream {name!r} {manifest_field} must be a string")
    raw_manifest_required = upstream.get("manifest_required")
    if raw_manifest_required is None:
        manifest_required = manifest is not None
    elif isinstance(raw_manifest_required, bool):
        manifest_required = raw_manifest_required
    else:
        raise ValueError(f"facade upstream {name!r} manifest_required must be a boolean")
    manifest_metadata = _verify_upstream_manifest_config(
        name=name,
        manifest=manifest,
        manifest_required=manifest_required,
        manifest_secret_env=manifest_secret_env,
        manifest_secret=manifest_secret,
        manifest_key_id=manifest_key_id,
        manifest_identity=manifest_identity,
    )
    return FacadeUpstream(
        name=name,
        tool_prefix=tool_prefix,
        default=bool(upstream.get("default", False)),
        transport=transport,
        url=url if isinstance(url, str) else None,
        command=command if isinstance(command, str) else None,
        args=tuple(args),
        cwd=cwd,
        env=dict(env) if isinstance(env, Mapping) else None,
        peer=peer,
        local_port=local_port,
        bridge_config=bridge_config,
        bridge_command=bridge_command if isinstance(bridge_command, str) else None,
        bridge_args=tuple(bridge_args),
        bridge_cwd=bridge_cwd,
        bridge_env=dict(bridge_env) if isinstance(bridge_env, Mapping) else None,
        bridge_private=bridge_private,
        bridge_ready_timeout=float(bridge_ready_timeout),
        transport_config=dict(transport_config) if isinstance(transport_config, Mapping) else None,
        manifest=Path(manifest) if manifest is not None else None,
        manifest_required=manifest_required,
        manifest_secret_env=manifest_secret_env,
        manifest_secret=manifest_secret,
        manifest_key_id=manifest_key_id,
        manifest_identity=manifest_identity,
        manifest_metadata=manifest_metadata,
        credential=credential,
    )


def _verify_upstream_manifest_config(
    *,
    name: str,
    manifest: str | Path | None,
    manifest_required: bool,
    manifest_secret_env: str | None,
    manifest_secret: str | None,
    manifest_key_id: str | None,
    manifest_identity: str | None,
) -> dict[str, Any] | None:
    if manifest is None:
        if manifest_required:
            raise ValueError(f"facade upstream {name!r} manifest is required")
        return None
    manifest_path = Path(manifest)
    if not manifest_path.is_file():
        raise ValueError(f"facade upstream {name!r} manifest file does not exist: {manifest_path}")
    manifest_document = load_manifest(manifest_path)
    signature = manifest_document.get("snulbug_signature")
    signature_key_id = signature.get("key_id") if isinstance(signature, Mapping) else None
    key_id = manifest_key_id or signature_key_id
    if not isinstance(key_id, str) or not key_id:
        raise ValueError(f"facade upstream {name!r} manifest key_id is required")
    secret = manifest_secret
    if not secret and manifest_secret_env:
        secret = os.environ.get(manifest_secret_env)
    if not secret:
        secret_source = f"environment variable {manifest_secret_env!r}" if manifest_secret_env else "manifest_secret"
        raise ValueError(f"facade upstream {name!r} manifest secret is required from {secret_source}")
    summary = verify_upstream_manifest(
        manifest_document,
        secrets={key_id: secret},
        expected_identity=manifest_identity,
    )
    return {
        **summary,
        "path": str(manifest_path),
        "required": manifest_required,
    }


def _upstream_metadata(upstream: FacadeUpstream) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "name": upstream.name,
        "transport": upstream.transport,
        "tool_prefix": upstream.tool_prefix,
        **dict(get_upstream_transport(upstream.transport).metadata(upstream)),
    }
    if upstream.manifest_metadata:
        metadata["manifest"] = dict(upstream.manifest_metadata)
    auth = credential_metadata(upstream.credential)
    if auth:
        metadata["auth"] = auth
    return _drop_empty(metadata)


def _facade_upstream_context(upstream: FacadeUpstream) -> dict[str, Any]:
    return _drop_empty(
        {
            "name": upstream.name,
            "transport": upstream.transport,
            "tool_prefix": upstream.tool_prefix,
            "default": upstream.default,
            **dict(get_upstream_transport(upstream.transport).context(upstream)),
            "manifest_identity": upstream.manifest_identity,
            "manifest_metadata": _copy_jsonish(upstream.manifest_metadata or {}),
            "manifest": _drop_empty(
                {
                    "identity": upstream.manifest_identity,
                    "metadata": _copy_jsonish(upstream.manifest_metadata or {}),
                }
            ),
        }
    )


def _parse_upstream(upstream: str) -> SplitResult:
    parsed = urlsplit(upstream)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("upstream must be an absolute http:// or https:// URL")
    return parsed


def _connection(upstream: SplitResult, timeout: float) -> http.client.HTTPConnection:
    host = upstream.hostname
    if host is None:
        raise ValueError("upstream host is required")
    port = upstream.port
    if upstream.scheme == "https":
        return http.client.HTTPSConnection(host, port=port, timeout=timeout)
    return http.client.HTTPConnection(host, port=port, timeout=timeout)


def _http_endpoint_reachable(url: str, timeout: float) -> bool:
    parsed = _parse_upstream(url)
    connection = _connection(parsed, timeout)
    try:
        connection.request("GET", _exact_target(parsed), headers={"host": parsed.netloc})
        response = connection.getresponse()
        response.read()
        return True
    except OSError:
        return False
    finally:
        connection.close()


def _drop_empty(value: Mapping[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if item not in (None, "", [], {})}


def _sequence(value: Any) -> list[Any]:
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return list(value)
    return []


def _exact_target(upstream: SplitResult) -> str:
    path = upstream.path or "/"
    return f"{path}?{upstream.query}" if upstream.query else path


def _request_headers(
    raw_headers: list[tuple[bytes, bytes]],
    upstream: SplitResult,
    *,
    content_length: int | None = None,
    lease_header: str = LEASE_HEADER,
) -> dict[str, str]:
    headers: dict[str, str] = {}
    for name, value in _strip_lease_headers(raw_headers, lease_header):
        lower_name = name.lower()
        if lower_name in HOP_BY_HOP_HEADERS or lower_name in {b"host", b"content-length", b"x-snulbug-renewal"}:
            continue
        headers[name.decode("latin-1")] = value.decode("latin-1")
    headers["Host"] = upstream.netloc
    if content_length is not None:
        headers["Content-Length"] = str(content_length)
    return headers


def _strip_lease_headers(raw_headers: list[tuple[bytes, bytes]], header: str) -> list[tuple[bytes, bytes]]:
    sensitive = {LEASE_HEADER.encode("ascii"), header.lower().encode("latin-1"), LEASE_RENEWAL_HEADER.encode("ascii")}
    return [(name, value) for name, value in raw_headers if name.lower() not in sensitive]


def _strip_cloudflare_access_credentials(raw_headers: Any) -> list[tuple[bytes, bytes]]:
    stripped = []
    sensitive = {
        b"cf-access-client-id",
        b"cf-access-client-secret",
        b"cf-access-jwt-assertion",
    }
    for name, value in raw_headers:
        raw_name = name if isinstance(name, bytes) else str(name).encode("latin-1")
        raw_value = value if isinstance(value, bytes) else str(value).encode("latin-1")
        if raw_name.lower() in sensitive:
            continue
        stripped.append((raw_name, raw_value))
    return stripped


def _strip_authorization_header(raw_headers: Any) -> list[tuple[bytes, bytes]]:
    stripped = []
    for name, value in raw_headers or []:
        raw_name = name if isinstance(name, bytes) else str(name).encode("latin-1")
        raw_value = value if isinstance(value, bytes) else str(value).encode("latin-1")
        if raw_name.lower() in {b"authorization", b"dpop"}:
            continue
        stripped.append((raw_name, raw_value))
    return stripped


def _anti_passthrough_metadata(scope: Scope, config: OAuthResourceConfig) -> dict[str, Any]:
    header_names = {
        (name if isinstance(name, bytes) else str(name).encode("latin-1")).lower()
        for name, _value in scope.get("headers", []) or []
    }
    authorization_present = b"authorization" in header_names
    dpop_present = b"dpop" in header_names
    if config.strip_authorization_upstream:
        disposition = "stripped" if authorization_present or dpop_present else "absent"
        reason_code = (
            "oauth.client_authorization_stripped" if authorization_present else "oauth.client_authorization_absent"
        )
    else:
        disposition = "forwarding_explicitly_allowed" if authorization_present else "absent"
        reason_code = "oauth.client_authorization_forwarding_explicitly_allowed"
    return {
        "enabled": True,
        "authorization_header_present": authorization_present,
        "dpop_header_present": dpop_present,
        "strip_authorization_upstream": config.strip_authorization_upstream,
        "client_authorization": disposition,
        "reason_code": reason_code,
    }


def _share_contract_metadata(contract: Mapping[str, Any] | None) -> dict[str, Any]:
    if not contract:
        return {}
    signature = _mapping(contract.get("snulbug_signature"))
    return _drop_empty(
        {
            "contract_digest": contract.get("binding_digest") or contract.get("digest"),
            "contract_binding_digest": contract.get("binding_digest"),
            "contract_document_digest": contract.get("digest"),
            "contract_key_id": signature.get("key_id"),
            "contract_signed": bool(signature),
            "contract_verified": True,
            "contract_required": True,
            "contract_runtime_status": "bound",
        }
    )


def _share_contract_summary(contract: Mapping[str, Any], *, metadata: Mapping[str, Any]) -> dict[str, Any]:
    share = _mapping(contract.get("share"))
    client = _mapping(contract.get("client"))
    policy = _mapping(contract.get("policy"))
    lease = _mapping(contract.get("lease"))
    auth = _mapping(contract.get("auth"))
    tunnel = _mapping(contract.get("tunnel"))
    health = _mapping(contract.get("health"))
    upstreams = [
        _drop_empty(
            {
                "name": upstream.get("name"),
                "transport": upstream.get("transport"),
                "url": upstream.get("url"),
                "route": upstream.get("route"),
                "member_id": upstream.get("member_id"),
            }
        )
        for upstream in (_mapping(item) for item in _sequence(contract.get("upstreams")))
    ]
    evidence = _mapping(contract.get("evidence"))
    traffic = _mapping(evidence.get("traffic"))
    return _drop_empty(
        {
            "schema": "snulbug.share-summary.v1",
            "version": 1,
            "status": "contract-bound",
            "mcp_url": client.get("url"),
            "trust_page": SHARE_TRUST_PAGE_PATH,
            "well_known": {
                "contract": SHARE_CONTRACT_WELL_KNOWN_PATH,
                "contract_digest": SHARE_CONTRACT_DIGEST_WELL_KNOWN_PATH,
                "summary": SHARE_SUMMARY_WELL_KNOWN_PATH,
            },
            "contract": dict(metadata),
            "share": {
                "id": share.get("id"),
                "provider": share.get("provider"),
                "preset": share.get("preset"),
                "task": share.get("task"),
                "ttl": share.get("ttl"),
            },
            "client": {
                "url": client.get("url"),
                "header_names": client.get("header_names"),
            },
            "policy": {
                "bundle": policy.get("bundle"),
                "active_policy": policy.get("active_policy"),
                "lifecycle_state": policy.get("lifecycle_state"),
                "signed": policy.get("lifecycle_signed"),
            },
            "lease": {
                "required": lease.get("required"),
                "header": lease.get("header"),
                "active": lease.get("active"),
                "active_count": lease.get("active_count"),
                "allow_tools": lease.get("allow_tools"),
                "allow_paths": lease.get("allow_paths"),
            },
            "auth": {
                "mode": auth.get("mode"),
                "resource": auth.get("resource"),
                "issuer": auth.get("issuer"),
                "audience": auth.get("audience"),
                "required_scopes": auth.get("required_scopes"),
                "strip_authorization_upstream": auth.get("strip_authorization_upstream"),
            },
            "upstreams": upstreams,
            "observed_tools": traffic.get("tools"),
            "tunnel": {
                "provider": tunnel.get("provider"),
                "public_url": tunnel.get("public_url"),
            },
            "doctor": {
                "ok": health.get("last_doctor_ok"),
                "last_checked_at": health.get("last_checked_at"),
                "summary": health.get("last_summary"),
            },
        }
    )


def _share_contract_trust_page(summary: Mapping[str, Any], contract: Mapping[str, Any]) -> str:
    contract_summary = _mapping(summary.get("contract"))
    share = _mapping(summary.get("share"))
    client = _mapping(summary.get("client"))
    policy = _mapping(summary.get("policy"))
    lease = _mapping(summary.get("lease"))
    auth = _mapping(summary.get("auth"))
    doctor = _mapping(summary.get("doctor"))
    upstreams = [_mapping(item) for item in _sequence(summary.get("upstreams"))]
    observed_tools = [_mapping(item) for item in _sequence(summary.get("observed_tools"))]
    digest = contract_summary.get("contract_digest") or "-"
    key_id = contract_summary.get("contract_key_id") or "-"
    signed = "yes" if contract_summary.get("contract_signed") else "no"
    runtime_status = contract_summary.get("contract_runtime_status") or "bound"
    doctor_ok = _trust_page_status(doctor.get("ok"))
    upstream_rows = (
        "".join(
            "<tr>"
            f"<td>{_html_value(upstream.get('name') or 'upstream')}</td>"
            f"<td>{_html_value(upstream.get('transport') or 'http')}</td>"
            f"<td><code>{_html_value(upstream.get('url') or '-')}</code></td>"
            "</tr>"
            for upstream in upstreams
        )
        or '<tr><td colspan="3">No upstreams declared</td></tr>'
    )
    tool_rows = (
        "".join(
            f"<tr><td>{_html_value(tool.get('value') or '-')}</td><td>{_html_value(tool.get('count') or 0)}</td></tr>"
            for tool in observed_tools[:12]
        )
        or '<tr><td colspan="2">No tools observed yet</td></tr>'
    )
    required_scopes = ", ".join(str(scope) for scope in _sequence(auth.get("required_scopes"))) or "-"
    allow_tools = ", ".join(str(tool) for tool in _sequence(lease.get("allow_tools"))) or "-"
    allow_paths = ", ".join(str(path) for path in _sequence(lease.get("allow_paths"))) or "-"
    contract_json = json.dumps(contract, indent=2, sort_keys=True)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>snulbug share</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: #f7f8f6;
      --fg: #18201b;
      --muted: #5e6a61;
      --line: #d6ddd6;
      --panel: #ffffff;
      --accent: #b43b2f;
      --ok: #1f7a4d;
      --warn: #a15c00;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{ --bg: #121512; --fg: #edf2ec; --muted: #aeb7af; --line: #313a32; --panel: #1b211c; }}
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--bg); color: var(--fg); }}
    main {{ width: min(1120px, calc(100vw - 32px)); margin: 0 auto; padding: 28px 0 40px; }}
    header {{ display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 24px; }}
    h1 {{ margin: 0; font-size: 28px; line-height: 1.1; letter-spacing: 0; }}
    h2 {{ margin: 0 0 12px; font-size: 16px; letter-spacing: 0; }}
    p {{ margin: 6px 0; color: var(--muted); }}
    code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    code {{ overflow-wrap: anywhere; }}
    pre {{ margin: 0; overflow: auto; white-space: pre-wrap; line-height: 1.45; }}
    .brand {{ color: var(--accent); font-weight: 700; font-size: 18px; }}
    .status {{ border: 1px solid var(--line); border-radius: 999px; padding: 7px 10px; font-size: 13px; }}
    .status.ok {{ color: var(--ok); }}
    .status.warn {{ color: var(--warn); }}
    .hero {{
      border-top: 1px solid var(--line);
      border-bottom: 1px solid var(--line);
      padding: 22px 0;
      margin-bottom: 20px;
    }}
    .digest {{ color: var(--fg); font-size: 14px; }}
    .grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }}
    .panel {{ background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 16px; }}
    .wide {{ grid-column: 1 / -1; }}
    dl {{ display: grid; grid-template-columns: minmax(120px, 190px) minmax(0, 1fr); gap: 8px 12px; margin: 0; }}
    dt {{ color: var(--muted); }}
    dd {{ margin: 0; min-width: 0; overflow-wrap: anywhere; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; border-top: 1px solid var(--line); padding: 9px 6px; vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; }}
    @media (max-width: 760px) {{
      main {{ width: min(100vw - 20px, 1120px); padding-top: 18px; }}
      header {{ align-items: flex-start; flex-direction: column; }}
      .grid {{ grid-template-columns: 1fr; }}
      dl {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <main>
    <header>
      <div class="brand">snulbug</div>
      <div class="status ok">contract bound</div>
    </header>
    <section class="hero">
      <h1>MCP share trust page</h1>
      <p class="digest"><code>{_html_value(digest)}</code></p>
      <p>
        Runtime <code>{_html_value(runtime_status)}</code>,
        signer key id <code>{_html_value(key_id)}</code>,
        signed <code>{_html_value(signed)}</code>,
        doctor {_html_value(doctor_ok)}.
      </p>
    </section>
    <section class="grid">
      <article class="panel">
        <h2>Connection</h2>
        <dl>
          <dt>MCP URL</dt><dd><code>{_html_value(client.get("url") or summary.get("mcp_url") or "-")}</code></dd>
          <dt>Provider</dt><dd>{_html_value(share.get("provider") or "-")}</dd>
          <dt>Task</dt><dd>{_html_value(share.get("task") or "-")}</dd>
          <dt>TTL</dt><dd>{_html_value(share.get("ttl") or "-")}</dd>
        </dl>
      </article>
      <article class="panel">
        <h2>Controls</h2>
        <dl>
          <dt>Policy</dt><dd>{_html_value(policy.get("lifecycle_state") or "-")}</dd>
          <dt>Lease required</dt><dd>{_html_value(_yes_no(lease.get("required")))}</dd>
          <dt>Auth mode</dt><dd>{_html_value(auth.get("mode") or "-")}</dd>
          <dt>Scopes</dt><dd>{_html_value(required_scopes)}</dd>
        </dl>
      </article>
      <article class="panel wide">
        <h2>Upstreams</h2>
        <table>
          <thead><tr><th>Name</th><th>Transport</th><th>URL</th></tr></thead>
          <tbody>{upstream_rows}</tbody>
        </table>
      </article>
      <article class="panel">
        <h2>Lease Bounds</h2>
        <dl>
          <dt>Allowed tools</dt><dd>{_html_value(allow_tools)}</dd>
          <dt>Allowed paths</dt><dd>{_html_value(allow_paths)}</dd>
        </dl>
      </article>
      <article class="panel">
        <h2>Observed Tools</h2>
        <table>
          <thead><tr><th>Tool</th><th>Count</th></tr></thead>
          <tbody>{tool_rows}</tbody>
        </table>
      </article>
      <article class="panel wide">
        <h2>Well-Known Endpoints</h2>
        <dl>
          <dt>Contract</dt><dd><code>{SHARE_CONTRACT_WELL_KNOWN_PATH}</code></dd>
          <dt>Digest</dt><dd><code>{SHARE_CONTRACT_DIGEST_WELL_KNOWN_PATH}</code></dd>
          <dt>Summary</dt><dd><code>{SHARE_SUMMARY_WELL_KNOWN_PATH}</code></dd>
        </dl>
      </article>
      <article class="panel wide">
        <h2>Contract JSON</h2>
        <pre>{_html_value(contract_json)}</pre>
      </article>
    </section>
  </main>
</body>
</html>
"""


def _trust_page_status(value: Any) -> str:
    if value is True:
        return "passed"
    if value is False:
        return "failed"
    return "not checked"


def _yes_no(value: Any) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def _html_value(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _is_oauth_resource_metadata_request(scope: Scope, config: OAuthResourceConfig) -> bool:
    method = str(scope.get("method", "GET")).upper()
    if method not in {"GET", "HEAD"}:
        return False
    metadata_path = urlsplit(oauth_resource_metadata_url(config)).path or "/.well-known/oauth-protected-resource"
    return str(scope.get("path", "/")).rstrip("/") == metadata_path.rstrip("/")


def _merge_headers(
    headers: list[tuple[bytes, bytes]], updates: Sequence[tuple[bytes, bytes]]
) -> list[tuple[bytes, bytes]]:
    update_names = {name.lower() for name, _value in updates}
    merged = [(name, value) for name, value in headers if name.lower() not in update_names]
    merged.extend(updates)
    return merged


def _headers_to_mapping(headers: list[tuple[bytes, bytes]]) -> dict[str, str | list[str]]:
    result: dict[str, str | list[str]] = {}
    for raw_name, raw_value in headers:
        name = raw_name.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        existing = result.get(name)
        if existing is None:
            result[name] = value
        elif isinstance(existing, list):
            existing.append(value)
        else:
            result[name] = [existing, value]
    return result


async def _forward_stream_http(
    scope: Scope,
    body: bytes,
    parsed: Any,
    target: str,
    *,
    credential: Any,
    timeout: float,
    lease_header: str = LEASE_HEADER,
):
    request = _jsonrpc_request(body, scope)
    headers = _request_headers(scope.get("headers", []), parsed, content_length=len(body), lease_header=lease_header)
    headers = modern_request_headers(headers, request)
    headers = apply_credential_header(headers, credential)
    return await scope[STREAM_SCOPE_KEY].forward_http(
        f"{parsed.scheme}://{parsed.netloc}{target}",
        headers=headers,
        body=body,
        timeout=timeout,
    )


def _read_modern_response(
    response: http.client.HTTPResponse, request: Mapping[str, Any], *, max_bytes: int | None
) -> dict[str, Any]:
    # Direct synchronous callers lack a managed stream session: never buffer SSE here.
    limit = min(max_bytes, 2 * 1024 * 1024) if max_bytes is not None else 2 * 1024 * 1024
    content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
    issue = None
    body = b""
    if content_type != "application/json":
        issue = "Streaming responses require the managed protocol middleware"
    else:
        body = response.read(limit + 1)
        issue = (
            "Upstream response exceeds the modern preview limit"
            if len(body) > limit
            else modern_response_issue(body, request)
        )
    if issue:
        return _json_response(protocol_error(request.get("id"), -32000, issue), status=502)
    return {
        "status": int(response.status),
        "headers": _response_headers(
            [
                (key, value)
                for key, value in response.getheaders()
                if key.lower() not in {"mcp-session-id", "last-event-id"}
            ]
        ),
        "body": body,
    }


def _response_headers(raw_headers: list[tuple[str, str]]) -> list[tuple[bytes, bytes]]:
    headers = []
    for name, value in raw_headers:
        encoded_name = name.encode("latin-1").lower()
        if encoded_name in HOP_BY_HOP_HEADERS:
            continue
        headers.append((name.encode("latin-1"), value.encode("latin-1")))
    return headers


async def _send_json(send: Send, *, status: int, payload: Mapping[str, Any]) -> None:
    response = _json_response(payload, status=status)
    await _send_response(
        send,
        status=response["status"],
        headers=response["headers"],
        body=response["body"],
    )


def _json_response(payload: Mapping[str, Any], *, status: int = 200) -> dict[str, Any]:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return {
        "status": status,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
        ],
        "body": body,
    }


def _text_response(text: str, *, status: int = 200) -> dict[str, Any]:
    body = text.encode("utf-8")
    return {
        "status": status,
        "headers": [
            (b"content-type", b"text/plain; charset=utf-8"),
            (b"content-length", str(len(body)).encode("ascii")),
        ],
        "body": body,
    }


def _html_response(text: str, *, status: int = 200) -> dict[str, Any]:
    body = text.encode("utf-8")
    return {
        "status": status,
        "headers": [
            (b"content-type", b"text/html; charset=utf-8"),
            (b"content-length", str(len(body)).encode("ascii")),
        ],
        "body": body,
    }


def _jsonrpc_request(body: bytes, scope: Scope | None = None) -> Mapping[str, Any] | None:
    payload = parse_policy_body(body, scope)
    return payload if isinstance(payload, Mapping) else None


def _mcp_request_metadata(request: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(request, Mapping):
        return {}
    method = request.get("method")
    if not isinstance(method, str):
        return {}
    metadata: dict[str, Any] = {"operation": method}
    operation, _, operation_detail = method.partition("/")
    if operation:
        metadata["mcp_operation"] = operation
    if operation_detail:
        metadata["mcp_operation_detail"] = operation_detail
    params = request.get("params")
    if isinstance(params, Mapping):
        target = params.get("name") or params.get("uri")
        if isinstance(target, str):
            metadata["target"] = target
        arguments = params.get("arguments")
        if isinstance(arguments, Mapping):
            metadata["argument_keys"] = sorted(str(key) for key in arguments)
    completion_metadata = mcp_completion_request_metadata(request)
    if completion_metadata:
        metadata["mcp_completion"] = completion_metadata
        if isinstance(completion_metadata.get("target"), str) and "target" not in metadata:
            metadata["target"] = completion_metadata["target"]
    task_metadata = mcp_task_request_metadata(request)
    if task_metadata:
        metadata["mcp_task"] = task_metadata
    progress_metadata = mcp_progress_request_metadata(request)
    if progress_metadata:
        metadata["mcp_progress"] = progress_metadata
    resource_metadata = mcp_resource_request_metadata(request)
    if resource_metadata:
        metadata["mcp_resource"] = resource_metadata
    server_to_client_metadata = mcp_server_to_client_request_metadata(request)
    if server_to_client_metadata:
        metadata["mcp_server_to_client"] = server_to_client_metadata
    return metadata


def _mcp_intent_context(
    request: Mapping[str, Any] | None,
    tool_schema_store: PolicyStateStore | None,
) -> dict[str, Any]:
    if not isinstance(request, Mapping) or request.get("method") != "tools/call":
        return {}
    params = request.get("params")
    if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
        return {}

    tool_name = str(params["name"])
    tool: dict[str, Any] = {
        "name": tool_name,
        "evidence_sources": ["name"],
        "confidence": "low",
    }
    if tool_schema_store is not None:
        encoded = tool_schema_store.get(f"{TOOL_SCHEMA_KEY_PREFIX}{tool_name}")
        if isinstance(encoded, str):
            try:
                schema = json.loads(encoded)
            except json.JSONDecodeError:
                tool["schema_cache_error"] = "invalid_json"
            else:
                if isinstance(schema, Mapping):
                    tool["inputSchema"] = schema
                    tool["evidence_sources"] = ["schema-cache", "name"]
                    tool["confidence"] = "high"

    intent = classify_mcp_tool(tool)
    if tool_schema_store is not None:
        encoded = tool_schema_store.get(f"{TOOL_METADATA_KEY_PREFIX}{tool_name}")
        execution = _mapping(parse_policy_body(encoded)).get("execution") if encoded else None
        if isinstance(execution, Mapping):
            intent["execution"] = dict(execution)
    intent["source"] = "schema-cache" if "schema-cache" in intent.get("evidence_sources", []) else "name"
    return intent


async def _read_body(receive: Receive) -> bytes:
    chunks = []
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


async def _capture_body(receive: Receive, *, max_bytes: int | None = None) -> tuple[bytes, Receive]:
    messages = []
    chunks = []
    total = 0
    while True:
        message = await receive()
        messages.append(message)
        if message["type"] != "http.request":
            break
        total += len(message.get("body", b""))
        if max_bytes is not None and total > max_bytes:
            raise ValueError("Request body exceeds configured limit")
        chunks.append(message.get("body", b""))
        if not message.get("more_body", False):
            break

    index = 0

    async def replay() -> dict[str, Any]:
        nonlocal index
        if index < len(messages):
            message = messages[index]
            index += 1
            return message
        return await receive()

    return b"".join(chunks), replay


def _scope_to_record_request(scope: Scope, body: bytes) -> dict[str, Any]:
    request: dict[str, Any] = {
        "method": str(scope.get("method", "GET")),
        "path": str(scope.get("path", "/")),
        "raw_path": _decode_bytes(scope.get("raw_path", b"")),
        "query_string": _decode_bytes(scope.get("query_string", b"")),
        "headers": _headers_to_mapping(scope.get("headers", [])),
        "client": list(scope["client"]) if scope.get("client") is not None else None,
        "scheme": str(scope.get("scheme", "http")),
    }
    if body:
        request["body"] = body.decode("utf-8", errors="replace")
        request["body_bytes_latin1"] = body.decode("latin-1")
    return request


def _trace_result(scope: Scope) -> dict[str, Any]:
    state = scope.get("state")
    trace = state.get("lua_trace") if isinstance(state, Mapping) else None
    if isinstance(trace, Mapping) and isinstance(trace.get("decision"), Mapping):
        return {
            "action": trace.get("action", trace["decision"].get("action", "continue")),
            "decision": dict(trace["decision"]),
            "trace": dict(trace),
            "body_read": bool(trace.get("body_read", False)),
        }
    return {
        "action": "unknown",
        "decision": {"action": "unknown"},
        "trace": {},
        "body_read": False,
    }


def _record_metadata(
    scope: Scope,
    *,
    tunnel_audit: TunnelAuditConfig,
    topology_audit: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {"source": "proxy"}
    state = scope.get("state")
    proxy_metadata = state.get("snulbug_proxy") if isinstance(state, Mapping) else None
    if isinstance(proxy_metadata, Mapping):
        metadata.update(proxy_metadata)
    if "access" not in metadata and (
        isinstance(metadata.get("auth"), Mapping)
        or isinstance(metadata.get("lease"), Mapping)
        or isinstance(metadata.get("lease_preview"), Mapping)
    ):
        metadata["access"] = _composed_access_metadata(
            scope,
            lease=_mapping(metadata.get("lease") or metadata.get("lease_preview")),
        )
    policy_backoff = state.get("snulbug_policy_backoff") if isinstance(state, Mapping) else None
    if isinstance(policy_backoff, Mapping):
        metadata["policy_backoff"] = dict(policy_backoff)
    capability_request = state.get("snulbug_capability_request") if isinstance(state, Mapping) else None
    if isinstance(capability_request, Mapping):
        metadata["capability_request"] = dict(capability_request)
    reload_metadata = state.get("snulbug_fabric_reload") if isinstance(state, Mapping) else None
    if isinstance(reload_metadata, Mapping):
        metadata["fabric_reload"] = dict(reload_metadata)
    tunnel_metadata = build_tunnel_audit_metadata(scope, config=tunnel_audit)
    if tunnel_metadata:
        metadata["tunnel"] = tunnel_metadata
    dynamic_topology = state.get("snulbug_topology_audit") if isinstance(state, Mapping) else None
    effective_topology = dynamic_topology if isinstance(dynamic_topology, Mapping) else topology_audit
    topology_metadata = annotate_topology_audit(effective_topology, metadata)
    if topology_metadata:
        metadata["topology"] = topology_metadata
    return metadata


def _internal_probe_metadata(scope: Scope, body: bytes) -> dict[str, Any] | None:
    headers = _headers_to_mapping(scope.get("headers", []))
    marker = _single_header(headers.get("x-snulbug-internal-probe"))
    user_agent = _single_header(headers.get("user-agent"))
    if marker != INTERNAL_SHARE_STATUS_PROBE and user_agent != INTERNAL_SHARE_STATUS_USER_AGENT:
        return None
    request = _jsonrpc_request(body, scope)
    if not isinstance(request, Mapping):
        return None
    if request.get("id") != INTERNAL_SHARE_STATUS_REQUEST_ID or request.get("method") != "tools/list":
        return None
    return {
        "kind": INTERNAL_SHARE_STATUS_PROBE,
        "request_id": INTERNAL_SHARE_STATUS_REQUEST_ID,
        "method": "tools/list",
        "user_agent": user_agent,
    }


def _single_header(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        for item in value:
            if isinstance(item, str):
                return item
    return None


def _valid_mcp_session_id(value: str) -> bool:
    if not value or len(value) > 256:
        return False
    return all(0x21 <= ord(char) <= 0x7E for char in value)


def _normalize_origin(value: str) -> str:
    raw = str(value).strip().rstrip("/")
    parsed = urlsplit(raw)
    if parsed.scheme and parsed.netloc:
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        netloc = host
        if parsed.port is not None:
            netloc = f"{netloc}:{parsed.port}"
        return f"{scheme}://{netloc}"
    return raw.lower()


def _ensure_scope_state(scope: Scope) -> dict[str, Any]:
    state = scope.get("state")
    if isinstance(state, dict):
        return state
    state = {}
    scope["state"] = state
    return state


def _set_proxy_metadata(scope: Scope, metadata: Mapping[str, Any]) -> None:
    state = _ensure_scope_state(scope)
    existing = state.get("snulbug_proxy")
    merged = dict(existing) if isinstance(existing, Mapping) else {}
    merged.update(metadata)
    state["snulbug_proxy"] = merged


def _record_upstream_exchange(
    scope: Scope,
    *,
    upstream: str,
    transport: str,
    error: Exception | None = None,
    response: Mapping[str, Any] | None = None,
    failure: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    observation = dict(failure or {})
    if error is not None:
        observation = upstream_failure(error, transport=transport)
        if isinstance(error, McpStreamError):
            observation = {"failure_code": "stream.failed", "execution": "unknown"}
    elif response is not None:
        observation = upstream_response_observation(response)
    state = _ensure_scope_state(scope)
    metadata = _mapping(state.get("snulbug_proxy"))
    exchanges = list(metadata.get("upstream_exchanges", []))
    exchanges.append({"upstream": upstream, "transport": transport, **observation})
    # Keep failures when bounding large fanouts, so successful siblings cannot erase the cause.
    if len(exchanges) > 20:
        exchanges = [item for item in exchanges if upstream_observation_failed(item)] + [
            item for item in exchanges if not upstream_observation_failed(item)
        ]
        _set_proxy_metadata(scope, {"upstream_exchanges_truncated": True})
    _set_proxy_metadata(scope, {"upstream_exchanges": exchanges[:20]})
    return observation


def _attach_proxy_reject_trace(
    scope: Scope,
    *,
    action: str,
    status: int,
    body: str,
    reason: str,
    reason_code: str,
    context: Mapping[str, Any] | None = None,
) -> None:
    decision = {
        "action": action,
        "status": status,
        "body": body,
        "reason": reason,
        "reason_code": reason_code,
        "context": dict(context or {}),
    }
    trace = {
        "action": action,
        "decision": decision,
        "duration_ms": 0.0,
        "instruction_count": 0,
        "scopes": [],
        "body_read": False,
    }
    state = _ensure_scope_state(scope)
    state["lua_trace"] = trace
    scope["lua_trace"] = trace


def _decode_bytes(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return str(value)


async def _send_response(send: Send, *, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})
