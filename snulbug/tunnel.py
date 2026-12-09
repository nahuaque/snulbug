from __future__ import annotations

import http.client
import json
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlsplit, urlunsplit

from .config import DEFAULT_CONFIG_PATH, DEFAULT_MCP_PROXY_CONFIG, load_mcp_proxy_config
from .public_origin import INGRESS_HEADERS_SCOPE_KEY, public_origin
from .quickstart import create_mcp_quickstart

DEFAULT_MCP_PATH = "/mcp"
DEFAULT_AUTH_FAILURE_STATUSES = (401, 403)
DEFAULT_TUNNEL_TOKEN_ENV = "SNULBUG_TOKEN"
DEFAULT_TUNNEL_OUTPUT_DIR = ".snulbug/configs"
DEFAULT_GENERIC_TUNNEL_HOST = "YOUR-TUNNEL-FORWARDING-DOMAIN"
DEFAULT_NGROK_FORWARDING_HOST = "YOUR-NGROK-FORWARDING-DOMAIN"
DEFAULT_NGROK_INTERNAL_URL = "https://snulbug-mcp.internal"
DEFAULT_NGROK_INTERNAL_ENDPOINT_NAME = "snulbug-mcp-internal"
DEFAULT_CLOUDFLARE_TUNNEL_HOST = "YOUR-CLOUDFLARE-TUNNEL-HOSTNAME"
DEFAULT_TAILSCALE_FUNNEL_HOST = "YOUR-HOST.YOUR-TAILNET.ts.net"
DEFAULT_PINGGY_FORWARDING_HOST = "YOUR-PINGGY-FORWARDING-DOMAIN"
DEFAULT_HOLEPUNCH_CLIENT_ORIGIN = "http://127.0.0.1:18080"
DEFAULT_SSH_CLIENT_ORIGIN = "http://127.0.0.1:18080"
DEFAULT_SSH_TARGET = "YOUR_SSH_USER@YOUR_SSH_HOST"
DEFAULT_SSH_REMOTE_BIND = "127.0.0.1"
DEFAULT_PUBLIC_URL_ENVS = {
    "generic": "TUNNEL_URL",
    "ngrok": "NGROK_URL",
    "cloudflare": "CLOUDFLARE_TUNNEL_URL",
    "tailscale": "TAILSCALE_FUNNEL_URL",
    "pinggy": "PINGGY_URL",
    "ssh": "SSH_TUNNEL_URL",
}
DEFAULT_PUBLIC_HOSTS = {
    "generic": DEFAULT_GENERIC_TUNNEL_HOST,
    "ngrok": DEFAULT_NGROK_FORWARDING_HOST,
    "cloudflare": DEFAULT_CLOUDFLARE_TUNNEL_HOST,
    "tailscale": DEFAULT_TAILSCALE_FUNNEL_HOST,
    "pinggy": DEFAULT_PINGGY_FORWARDING_HOST,
    "ssh": "127.0.0.1:18080",
}


@dataclass(frozen=True)
class TunnelProviderContext:
    """Resolved inputs passed to a tunnel provider plugin."""

    origin: str
    endpoint: str
    public_endpoint: str
    token_env: str
    config_path: str | Path
    output_dir: str | Path
    doctor_command: str
    options: Mapping[str, Any] = field(default_factory=dict)


class TunnelProvider:
    """Extension point for tunnel and peer-bridge provider integrations."""

    name = "generic"
    public_url_env: str | None = DEFAULT_PUBLIC_URL_ENVS["generic"]
    default_public_host: str | None = DEFAULT_PUBLIC_HOSTS["generic"]
    remote_label = "Public MCP URL"
    share_target = "public MCP URL"
    default_scheme = "https"

    def public_endpoint(self, *, public_url: str | None, hostname: str | None, path: str) -> str:
        if public_url:
            return _normalize_url(public_url, path)
        if not self.default_public_host and not hostname:
            raise ValueError(f"provider {self.name!r} requires --url or --hostname")
        return f"{self.default_scheme}://{hostname or self.default_public_host}{_normalize_path(path)}"

    def build_plan(self, context: TunnelProviderContext) -> dict[str, Any]:
        return {
            "commands": [
                {
                    "id": "run-provider-tunnel",
                    "title": "Expose snulbug with your tunnel provider",
                    "description": "Point the tunnel at the snulbug proxy origin, not the upstream MCP server.",
                    "command": (
                        f"# Configure your tunnel provider to forward public HTTPS traffic to {context.origin}"
                    ),
                }
            ],
            "traffic_policy": None,
            "bridge": None,
            "client": self.client(context),
            "doctor": self.doctor(context),
        }

    def init_files(self, context: TunnelProviderContext, plan: Mapping[str, Any]) -> list[dict[str, str]]:
        return []

    def readme_notes(self, plan: Mapping[str, Any]) -> str:
        return ""

    def default_public_origin(self) -> str | None:
        if self.default_public_host is None:
            return None
        return f"{self.default_scheme}://{self.default_public_host}"

    def is_default_public_endpoint(self, public_endpoint: str) -> bool:
        default_origin = self.default_public_origin()
        return bool(default_origin and _url_origin(public_endpoint) == default_origin)

    def display_public_endpoint(self, public_endpoint: str) -> str:
        if not self.is_default_public_endpoint(public_endpoint) or not self.public_url_env:
            return public_endpoint
        parsed = urlsplit(public_endpoint)
        suffix = parsed.path or DEFAULT_MCP_PATH
        if parsed.query:
            suffix = f"{suffix}?{parsed.query}"
        return f"${{{self.public_url_env}}}{suffix}"

    def default_public_url_report_lines(self) -> list[str]:
        if not self.public_url_env:
            return []
        origin = self.default_public_origin()
        if not origin:
            return []
        title = f"{self.name.title()} URL"
        note = "Set this to the exact public HTTPS origin printed or assigned by your tunnel provider."
        return [
            f"## {title}",
            "",
            note,
            "",
            "```bash",
            f"export {self.public_url_env}={origin}",
            "```",
            "",
        ]

    def client(self, context: TunnelProviderContext) -> dict[str, Any]:
        return {
            "url": context.public_endpoint,
            "headers": {"Authorization": f"Bearer ${{{context.token_env}}}"},
        }

    def doctor(self, context: TunnelProviderContext) -> dict[str, Any]:
        return {
            "command": context.doctor_command,
            "local_url": context.endpoint,
            "public_url": context.public_endpoint,
        }

    def matches_request(self, headers: Mapping[str, str], public_url: str | None) -> bool:
        return False

    def audit_metadata(self, headers: Mapping[str, str], metadata: Mapping[str, Any]) -> dict[str, Any]:
        return {}


class NgrokTunnelProvider(TunnelProvider):
    name = "ngrok"
    public_url_env = DEFAULT_PUBLIC_URL_ENVS["ngrok"]
    default_public_host = DEFAULT_PUBLIC_HOSTS["ngrok"]

    def build_plan(self, context: TunnelProviderContext) -> dict[str, Any]:
        internal_url = _ngrok_internal_endpoint_url(_option_str(context.options, "ngrok_internal_url"))
        endpoint_name = _option_str(context.options, "ngrok_endpoint_name") or DEFAULT_NGROK_INTERNAL_ENDPOINT_NAME
        public_origin = self.display_public_endpoint(_url_origin(context.public_endpoint))
        agent_config_file = _shell_path(Path(context.output_dir) / "ngrok-agent.yml")
        traffic_policy_file = _shell_path(Path(context.output_dir) / "ngrok-traffic-policy.yml")
        http_routes = context.options.get("http_routes", [])
        traffic_policy = {
            "path": traffic_policy_file,
            "mode": "cloud-endpoint",
            "internal_endpoint": internal_url,
            "agent_config": agent_config_file,
            "checks": [
                "deny unregistered paths" if http_routes else "deny non-MCP paths",
                "require Authorization header",
                "require Bearer token shape",
                "restrict HTTP methods",
                "require JSON content type on POST",
                "add snulbug/ngrok audit headers",
                "capture and validate the original public host and scheme before forwarding",
                "forward allowed traffic to the ngrok internal Agent Endpoint",
            ],
        }
        if http_routes:
            traffic_policy["http_routes"] = list(http_routes)
            traffic_policy["checks"].append("apply MCP edge checks only to the MCP path; HTTP backends own app auth")
        bridge = {
            "transport": "ngrok-internal",
            "mode": "cloud-endpoint",
            "internal_url": internal_url,
            "endpoint_name": endpoint_name,
            "agent_config": "ngrok-agent.yml",
        }
        return {
            "commands": [
                {
                    "id": "run-ngrok-agent",
                    "title": "Run the ngrok internal Agent Endpoint",
                    "description": (
                        "Start the ngrok agent endpoint that privately forwards the ngrok Cloud Endpoint "
                        "to the local snulbug proxy origin."
                    ),
                    "command": f"ngrok start --config {agent_config_file} --all",
                },
                {
                    "id": "attach-ngrok-cloud-policy",
                    "title": "Attach the Traffic Policy to your ngrok Cloud Endpoint",
                    "description": (
                        "Create or choose the public Cloud Endpoint, then attach the generated Traffic Policy. "
                        "The policy performs coarse MCP checks and forwards allowed traffic to the internal endpoint."
                    ),
                    "command": _shell_print_command(
                        [
                            f"In the ngrok dashboard, create or choose {public_origin}.",
                            f"Attach {traffic_policy_file} as the endpoint Traffic Policy.",
                        ]
                    ),
                },
            ],
            "traffic_policy": traffic_policy,
            "bridge": bridge,
            "client": self.client(context),
            "doctor": self.doctor(context),
        }

    def init_files(self, context: TunnelProviderContext, plan: Mapping[str, Any]) -> list[dict[str, str]]:
        bridge = plan.get("bridge") if isinstance(plan.get("bridge"), Mapping) else {}
        internal_url = str(bridge.get("internal_url") or DEFAULT_NGROK_INTERNAL_URL)
        endpoint_name = str(bridge.get("endpoint_name") or DEFAULT_NGROK_INTERNAL_ENDPOINT_NAME)
        return [
            {
                "path": "ngrok-traffic-policy.yml",
                "kind": "ngrok-traffic-policy",
                "contents": _ngrok_traffic_policy(
                    context.public_endpoint,
                    internal_url=internal_url,
                    http_routes=plan.get("traffic_policy", {}).get("http_routes", []),
                ),
            },
            {
                "path": "ngrok-agent.yml",
                "kind": "ngrok-agent-config",
                "contents": _ngrok_agent_config(context.origin, internal_url=internal_url, endpoint_name=endpoint_name),
            },
        ]

    def readme_notes(self, plan: Mapping[str, Any]) -> str:
        return _ngrok_readme_notes(plan)

    def default_public_url_report_lines(self) -> list[str]:
        return _provider_default_url_report_lines(
            self,
            title="Ngrok forwarding URL",
            note=(
                "Set this to the exact `Forwarding` HTTPS origin printed by the ngrok CLI. "
                "Do not assume an `ngrok.app` domain; random free URLs may use `ngrok-free.dev`, "
                "`ngrok-free.app`, or another ngrok-owned domain."
            ),
        )

    def matches_request(self, headers: Mapping[str, str], public_url: str | None) -> bool:
        host = (_host_from_url(public_url) or headers.get("x-forwarded-host") or headers.get("host") or "").lower()
        header_blob = " ".join(f"{name}:{value}" for name, value in headers.items()).lower()
        return "ngrok" in host or "ngrok" in header_blob

    def audit_metadata(self, headers: Mapping[str, str], metadata: Mapping[str, Any]) -> dict[str, Any]:
        return _drop_empty(
            {
                "request_id": headers.get("x-ngrok-request-id") or headers.get("ngrok-request-id"),
                "trace_id": headers.get("x-ngrok-trace-id") or headers.get("ngrok-trace-id"),
            }
        )


class CloudflareTunnelProvider(TunnelProvider):
    name = "cloudflare"
    public_url_env = DEFAULT_PUBLIC_URL_ENVS["cloudflare"]
    default_public_host = DEFAULT_PUBLIC_HOSTS["cloudflare"]

    def build_plan(self, context: TunnelProviderContext) -> dict[str, Any]:
        public_host = urlsplit(context.public_endpoint).hostname or DEFAULT_CLOUDFLARE_TUNNEL_HOST
        return {
            "commands": [
                {
                    "id": "create-cloudflare-tunnel",
                    "title": "Create and route a Cloudflare Tunnel",
                    "description": "Create a named tunnel and route the public hostname to it.",
                    "command": "\n".join(
                        [
                            "cloudflared tunnel create snulbug-mcp",
                            f"cloudflared tunnel route dns snulbug-mcp {public_host}",
                        ]
                    ),
                },
                {
                    "id": "run-cloudflare-tunnel",
                    "title": "Run cloudflared with generated ingress config",
                    "description": "The generated config routes only the public MCP hostname to snulbug.",
                    "command": (
                        f"cloudflared tunnel --config {_shell_path(Path(context.output_dir) / 'cloudflared.yml')} "
                        "run snulbug-mcp"
                    ),
                },
            ],
            "traffic_policy": None,
            "bridge": None,
            "client": self.client(context),
            "doctor": self.doctor(context),
        }

    def init_files(self, context: TunnelProviderContext, plan: Mapping[str, Any]) -> list[dict[str, str]]:
        return [
            {
                "path": "cloudflared.yml",
                "kind": "cloudflared-config",
                "contents": _cloudflared_config(context.origin, context.public_endpoint),
            }
        ]

    def default_public_url_report_lines(self) -> list[str]:
        return _provider_default_url_report_lines(
            self,
            title="Cloudflare Tunnel URL",
            note=(
                "Set this to the actual Cloudflare Tunnel HTTPS origin that routes to snulbug. "
                "For named tunnels, pass `--hostname` or replace the generated placeholder in "
                "`cloudflared.yml` before running cloudflared."
            ),
        )

    def matches_request(self, headers: Mapping[str, str], public_url: str | None) -> bool:
        header_blob = " ".join(f"{name}:{value}" for name, value in headers.items()).lower()
        return "cf-ray" in headers or "cf-connecting-ip" in headers or "cloudflare" in header_blob

    def audit_metadata(self, headers: Mapping[str, str], metadata: Mapping[str, Any]) -> dict[str, Any]:
        return _drop_empty(
            {
                "ray": headers.get("cf-ray"),
                "connecting_ip": headers.get("cf-connecting-ip"),
                "ip_country": headers.get("cf-ipcountry"),
                "visitor": _parse_json(headers.get("cf-visitor", "")),
                "access_authenticated_user_email": headers.get("cf-access-authenticated-user-email"),
            }
        )


class TailscaleTunnelProvider(TunnelProvider):
    name = "tailscale"
    public_url_env = DEFAULT_PUBLIC_URL_ENVS["tailscale"]
    default_public_host = DEFAULT_PUBLIC_HOSTS["tailscale"]

    def build_plan(self, context: TunnelProviderContext) -> dict[str, Any]:
        return {
            "commands": [
                {
                    "id": "run-tailscale-funnel",
                    "title": "Expose snulbug with Tailscale Funnel",
                    "description": "Funnel exposes the snulbug proxy URL publicly; snulbug still enforces MCP policy.",
                    "command": f"sudo tailscale funnel {_tailscale_target(context.origin)}",
                }
            ],
            "traffic_policy": None,
            "bridge": None,
            "client": self.client(context),
            "doctor": self.doctor(context),
        }

    def readme_notes(self, plan: Mapping[str, Any]) -> str:
        return _tailscale_readme_notes(plan)

    def default_public_url_report_lines(self) -> list[str]:
        return _provider_default_url_report_lines(
            self,
            title="Tailscale Funnel URL",
            note="Set this to the public Funnel HTTPS origin for this machine, usually `https://HOST.TAILNET.ts.net`.",
        )

    def matches_request(self, headers: Mapping[str, str], public_url: str | None) -> bool:
        hostname = _host_from_url(public_url)
        if hostname is None:
            authority = headers.get("x-forwarded-host") or headers.get("host")
            hostname = _host_from_url(f"//{authority}") if authority else None
        return is_tailscale_hostname(hostname)

    def audit_metadata(self, headers: Mapping[str, str], metadata: Mapping[str, Any]) -> dict[str, Any]:
        return _drop_empty({"tsnet_host": is_tailscale_hostname(metadata.get("public_host"))})


class PinggyTunnelProvider(TunnelProvider):
    name = "pinggy"
    public_url_env = DEFAULT_PUBLIC_URL_ENVS["pinggy"]
    default_public_host = DEFAULT_PUBLIC_HOSTS["pinggy"]

    def build_plan(self, context: TunnelProviderContext) -> dict[str, Any]:
        return {
            "commands": [
                {
                    "id": "run-pinggy",
                    "title": "Expose snulbug with Pinggy",
                    "description": (
                        "Point a Pinggy SSH HTTP tunnel at the snulbug proxy origin. "
                        "Copy the HTTPS forwarding URL printed by Pinggy before running doctor."
                    ),
                    "command": f"ssh -p 443 -R0:{_pinggy_target(context.origin)} free.pinggy.io",
                }
            ],
            "traffic_policy": None,
            "bridge": None,
            "client": self.client(context),
            "doctor": self.doctor(context),
        }

    def default_public_url_report_lines(self) -> list[str]:
        return _provider_default_url_report_lines(
            self,
            title="Pinggy forwarding URL",
            note=(
                "Set this to the exact Pinggy HTTPS URL printed by the SSH tunnel command. "
                "Free Pinggy URLs commonly use a `pinggy-free.link` domain."
            ),
        )

    def matches_request(self, headers: Mapping[str, str], public_url: str | None) -> bool:
        host = (_host_from_url(public_url) or headers.get("x-forwarded-host") or headers.get("host") or "").lower()
        header_blob = " ".join(f"{name}:{value}" for name, value in headers.items()).lower()
        return "pinggy" in host or "pinggy" in header_blob

    def audit_metadata(self, headers: Mapping[str, str], metadata: Mapping[str, Any]) -> dict[str, Any]:
        return _drop_empty({"request_id": headers.get("x-request-id") or headers.get("x-correlation-id")})


class SshTunnelProvider(TunnelProvider):
    name = "ssh"
    public_url_env = DEFAULT_PUBLIC_URL_ENVS["ssh"]
    default_public_host = DEFAULT_PUBLIC_HOSTS["ssh"]
    remote_label = "SSH tunnel MCP URL"
    share_target = "SSH tunnel MCP URL"
    default_scheme = "http"

    def public_endpoint(self, *, public_url: str | None, hostname: str | None, path: str) -> str:
        if public_url:
            return _normalize_url(public_url, path)
        return _normalize_url(DEFAULT_SSH_CLIENT_ORIGIN, path)

    def build_plan(self, context: TunnelProviderContext) -> dict[str, Any]:
        local_target = _host_port_from_origin(context.origin)
        client_target = _host_port_from_origin(_url_origin(context.public_endpoint))
        ssh_target = _option_str(context.options, "hostname") or DEFAULT_SSH_TARGET
        remote_bind = DEFAULT_SSH_REMOTE_BIND
        command_argv = [
            "ssh",
            "-N",
            "-T",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "BatchMode=yes",
            "-R",
            f"{remote_bind}:{client_target['port']}:{local_target['host']}:{local_target['port']}",
            ssh_target,
        ]
        bridge = {
            "transport": "ssh",
            "mode": "reverse",
            "ssh_target": ssh_target,
            "remote_bind": remote_bind,
            "remote_port": client_target["port"],
            "local_host": local_target["host"],
            "local_port": local_target["port"],
            "client_url": context.public_endpoint,
            "command_argv": command_argv,
        }
        return {
            "commands": [
                {
                    "id": "run-ssh-reverse-tunnel",
                    "title": "Run the reverse SSH tunnel",
                    "description": (
                        "Expose the local snulbug gateway on a remote SSH host without using a public tunnel "
                        "provider. The default binds the remote port to 127.0.0.1 on that SSH host."
                    ),
                    "command": _shell_command(command_argv),
                }
            ],
            "traffic_policy": None,
            "bridge": bridge,
            "client": self.client(context),
            "doctor": self.doctor(context),
        }

    def init_files(self, context: TunnelProviderContext, plan: Mapping[str, Any]) -> list[dict[str, str]]:
        bridge = plan.get("bridge") if isinstance(plan.get("bridge"), Mapping) else {}
        command_argv = _string_sequence(bridge.get("command_argv"))
        command = _shell_command(command_argv) if command_argv else ""
        return [
            {
                "path": "ssh-tunnel.sh",
                "kind": "ssh-tunnel-script",
                "contents": _ssh_tunnel_script(command, bridge),
            }
        ]

    def readme_notes(self, plan: Mapping[str, Any]) -> str:
        return _ssh_readme_notes(plan)

    def default_public_url_report_lines(self) -> list[str]:
        return _provider_default_url_report_lines(
            self,
            title="SSH tunnel client URL",
            note=(
                "Set this to the MCP URL reachable from the SSH remote side. The default "
                "`http://127.0.0.1:18080/mcp` is loopback on the SSH host, not on your laptop."
            ),
        )

    def matches_request(self, headers: Mapping[str, str], public_url: str | None) -> bool:
        header_blob = " ".join(f"{name}:{value}" for name, value in headers.items()).lower()
        return "ssh" in header_blob or "x-snulbug-tunnel-provider:ssh" in header_blob

    def audit_metadata(self, headers: Mapping[str, str], metadata: Mapping[str, Any]) -> dict[str, Any]:
        return _drop_empty(
            {
                "transport": "ssh",
                "mode": "reverse",
                "client_loopback": _is_loopback_host(str(metadata.get("host") or "")),
            }
        )


class HolepunchTunnelProvider(TunnelProvider):
    name = "holepunch"
    public_url_env = None
    default_public_host = None
    remote_label = "Client bridge MCP URL"
    share_target = "peer bridge details"
    default_scheme = "http"

    def public_endpoint(self, *, public_url: str | None, hostname: str | None, path: str) -> str:
        if public_url:
            return _normalize_url(public_url, path)
        origin = f"http://{hostname}" if hostname else DEFAULT_HOLEPUNCH_CLIENT_ORIGIN
        return _normalize_url(origin, path)

    def build_plan(self, context: TunnelProviderContext) -> dict[str, Any]:
        origin_target = _host_port_from_origin(context.origin)
        client_target = _host_port_from_origin(_url_origin(context.public_endpoint))
        bridge = {
            "transport": "hypertele",
            "mode": "private",
            "server_config": "hypertele-server.json",
            "client_config": "hypertele-client.json",
            "server_address": origin_target["host"],
            "server_port": origin_target["port"],
            "client_url": context.public_endpoint,
            "client_host": client_target["host"],
            "client_port": client_target["port"],
        }
        return {
            "commands": [
                {
                    "id": "run-hypertele-server",
                    "title": "Run the Hypertele server bridge on the snulbug machine",
                    "description": (
                        "Expose only the local snulbug origin to allowed Holepunch peers. "
                        "The command prints the server peer key for the client side."
                    ),
                    "command": (
                        f"hypertele-server -l {origin_target['port']} --address {origin_target['host']} "
                        f"-c {_shell_path(Path(context.output_dir) / 'hypertele-server.json')} --private"
                    ),
                },
                {
                    "id": "run-hypertele-client",
                    "title": "Run the Hypertele client bridge on the MCP client machine",
                    "description": "Bind a local client-side MCP port and forward it over the private peer bridge.",
                    "command": (
                        f"hypertele -p {client_target['port']} "
                        f"-c {_shell_path(Path(context.output_dir) / 'hypertele-client.json')} --private"
                    ),
                },
            ],
            "traffic_policy": None,
            "bridge": bridge,
            "client": self.client(context),
            "doctor": self.doctor(context),
        }

    def init_files(self, context: TunnelProviderContext, plan: Mapping[str, Any]) -> list[dict[str, str]]:
        return [
            {
                "path": "hypertele-server.json",
                "kind": "hypertele-server-config",
                "contents": _hypertele_server_config(),
            },
            {
                "path": "hypertele-client.json",
                "kind": "hypertele-client-config",
                "contents": _hypertele_client_config(),
            },
        ]

    def readme_notes(self, plan: Mapping[str, Any]) -> str:
        return _holepunch_readme_notes(plan)

    def matches_request(self, headers: Mapping[str, str], public_url: str | None) -> bool:
        header_blob = " ".join(f"{name}:{value}" for name, value in headers.items()).lower()
        return "holepunch" in header_blob or "hypertele" in header_blob

    def audit_metadata(self, headers: Mapping[str, str], metadata: Mapping[str, Any]) -> dict[str, Any]:
        return _drop_empty(
            {
                "transport": headers.get("x-snulbug-holepunch-transport")
                or headers.get("x-snulbug-peer-transport")
                or "hypertele",
                "peer": headers.get("x-snulbug-holepunch-peer") or headers.get("x-snulbug-peer-key"),
                "bridge": headers.get("x-snulbug-bridge-id"),
                "client_bridge": _is_loopback_host(str(metadata.get("host") or "")),
            }
        )


_TUNNEL_PROVIDER_REGISTRY: dict[str, TunnelProvider] = {}


def register_tunnel_provider(provider: TunnelProvider, *, replace: bool = False) -> None:
    """Register a tunnel provider plugin.

    Plugins usually call this during package import. Built-in providers are
    registered by snulbug itself.
    """

    name = provider.name.strip().lower()
    if not name or name == "auto":
        raise ValueError("tunnel provider name must be non-empty and must not be 'auto'")
    if name in _TUNNEL_PROVIDER_REGISTRY and not replace:
        raise ValueError(f"tunnel provider already registered: {name}")
    _TUNNEL_PROVIDER_REGISTRY[name] = provider


def get_tunnel_provider(name: str) -> TunnelProvider:
    provider = _TUNNEL_PROVIDER_REGISTRY.get(name.strip().lower())
    if provider is None:
        raise ValueError(f"provider must be one of: {', '.join(list_tunnel_providers())}")
    return provider


def list_tunnel_providers() -> tuple[str, ...]:
    return tuple(_TUNNEL_PROVIDER_REGISTRY)


def _option_str(options: Mapping[str, Any], key: str) -> str | None:
    value = options.get(key)
    return str(value) if value is not None else None


def _string_sequence(value: Any) -> list[str]:
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return [str(item) for item in value]
    return []


def _provider_default_url_report_lines(provider: TunnelProvider, *, title: str, note: str) -> list[str]:
    env = provider.public_url_env
    origin = provider.default_public_origin()
    if env is None or origin is None:
        return []
    return [
        f"## {title}",
        "",
        note,
        "",
        "```bash",
        f"export {env}={origin}",
        "```",
        "",
    ]


for _provider in (
    TunnelProvider(),
    NgrokTunnelProvider(),
    CloudflareTunnelProvider(),
    TailscaleTunnelProvider(),
    PinggyTunnelProvider(),
    SshTunnelProvider(),
    HolepunchTunnelProvider(),
):
    register_tunnel_provider(_provider)


TUNNEL_PROVIDERS = list_tunnel_providers()

_DOCTOR_REQUEST = {
    "jsonrpc": "2.0",
    "id": "snulbug-doctor-tools-list",
    "method": "tools/list",
    "params": {},
}


@dataclass(frozen=True)
class HttpProbe:
    url: str
    status: int | None
    headers: Mapping[str, str]
    body_size: int
    body_sample: str
    json_body: Any
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status": self.status,
            "headers": dict(self.headers),
            "body_size": self.body_size,
            "body_sample": self.body_sample,
            "json": self.json_body,
            "error": self.error,
        }


@dataclass(frozen=True)
class TunnelAuditConfig:
    provider: str = "auto"
    public_url: str | None = None

    def __post_init__(self) -> None:
        if self.provider != "auto" and self.provider not in list_tunnel_providers():
            raise ValueError(f"tunnel provider must be 'auto' or one of: {', '.join(list_tunnel_providers())}")


def parse_tunnel_headers(values: Sequence[str] | None, *, token: str | None = None) -> dict[str, str]:
    """Parse repeated CLI-style HTTP headers."""

    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for value in values or ():
        name, separator, header_value = value.partition(":")
        if not separator:
            name, separator, header_value = value.partition("=")
        if not separator or not name.strip() or not header_value.strip():
            raise ValueError("headers must use 'Name: value' or 'Name=value'")
        name = name.strip()
        header_value = header_value.strip()
        if "\n" in name or "\r" in name or "\n" in header_value or "\r" in header_value:
            raise ValueError("headers must not contain newlines")
        headers[name] = header_value
    return headers


def build_tunnel_audit_metadata(
    scope: Mapping[str, Any],
    *,
    config: TunnelAuditConfig | None = None,
) -> dict[str, Any]:
    """Extract provider-aware tunnel audit metadata from an ASGI HTTP scope."""

    config = config or TunnelAuditConfig()
    headers = _scope_headers({"headers": scope.get(INGRESS_HEADERS_SCOPE_KEY, scope.get("headers", []))})
    host = headers.get("host")
    forwarded_host = headers.get("x-forwarded-host") or headers.get("x-original-host")
    public_url = config.public_url or _public_url_from_headers(scope, headers)
    provider = config.provider if config.provider != "auto" else _infer_tunnel_provider(headers, public_url)
    provider_plugin = get_tunnel_provider(provider)

    metadata: dict[str, Any] = {
        "provider": provider,
        "inferred": config.provider == "auto",
        "public_url": public_url,
        "public_host": _host_from_url(public_url) or forwarded_host or host,
        "host": host,
        "forwarded_host": forwarded_host,
        "forwarded_proto": headers.get("x-forwarded-proto"),
        "forwarded_for": _forwarded_chain(headers.get("x-forwarded-for")),
        "client": _scope_client(scope),
        "source_ip": _source_ip(headers, scope),
        "edge_request_id": _edge_request_id(provider, headers),
    }
    provider_metadata = provider_plugin.audit_metadata(headers, metadata)
    if provider_metadata:
        metadata[provider] = provider_metadata
    return _drop_empty(metadata)


def init_tunnel_provider(
    *,
    provider: str,
    config: str | Path | None = None,
    local_url: str | None = None,
    public_url: str | None = None,
    hostname: str | None = None,
    ngrok_internal_url: str | None = None,
    ngrok_endpoint_name: str = DEFAULT_NGROK_INTERNAL_ENDPOINT_NAME,
    token_env: str = DEFAULT_TUNNEL_TOKEN_ENV,
    path: str = DEFAULT_MCP_PATH,
    output_dir: str | Path | None = None,
    doctor_command: str | None = None,
    force: bool = False,
    write: bool = True,
) -> dict[str, Any]:
    """Generate provider-specific tunnel setup snippets for a snulbug MCP proxy."""

    provider_plugin = get_tunnel_provider(provider)
    provider = provider_plugin.name
    if not token_env:
        raise ValueError("token_env must not be empty")
    if provider != "ngrok" and (
        ngrok_internal_url is not None or ngrok_endpoint_name != DEFAULT_NGROK_INTERNAL_ENDPOINT_NAME
    ):
        raise ValueError("ngrok_internal_url and ngrok_endpoint_name are only valid for provider='ngrok'")
    if provider == "ngrok" and not ngrok_endpoint_name.strip():
        raise ValueError("ngrok_endpoint_name must not be empty")
    config_result = _load_config(config)
    if config_result["explicit"] and config_result["ok"] is not True:
        raise ValueError(str(config_result["message"]))

    effective_output_dir = Path(output_dir) if output_dir is not None else Path(DEFAULT_TUNNEL_OUTPUT_DIR)
    endpoint = _infer_local_endpoint(local_url, config_result.get("proxy_config"), path)
    origin = _origin_from_endpoint(endpoint, path)
    public_endpoint = _public_endpoint(provider, public_url=public_url, hostname=hostname, path=path)
    generated_quickstart = None
    config_path = config_result["path"]
    if write and config_result["ok"] is not True:
        generated_quickstart = create_mcp_quickstart(
            effective_output_dir,
            preset="tunnel-safe",
            upstream=DEFAULT_MCP_PROXY_CONFIG["upstream"],
            token="local-dev-secret",
            host=urlsplit(endpoint).hostname or str(DEFAULT_MCP_PROXY_CONFIG["host"]),
            port=urlsplit(endpoint).port or int(DEFAULT_MCP_PROXY_CONFIG["port"]),
            tunnel_provider=provider,
            tunnel_public_url=public_endpoint,
            force=force,
        )
        config_path = Path(generated_quickstart["config"])
    provider_context = TunnelProviderContext(
        origin=origin,
        endpoint=endpoint,
        public_endpoint=public_endpoint,
        token_env=token_env,
        config_path=config_path or Path(DEFAULT_CONFIG_PATH),
        output_dir=effective_output_dir,
        doctor_command=doctor_command or _share_doctor_command(None),
        options={
            "hostname": hostname,
            "ngrok_internal_url": ngrok_internal_url,
            "ngrok_endpoint_name": ngrok_endpoint_name,
            "http_routes": (config_result.get("proxy_config") or {}).get("http_routes", []),
        },
    )
    plan = provider_plugin.build_plan(provider_context)
    files = _tunnel_init_files(
        provider,
        origin=origin,
        endpoint=endpoint,
        public_endpoint=public_endpoint,
        token_env=token_env,
        plan=plan,
        config_path=config_path or Path(DEFAULT_CONFIG_PATH),
        output_dir=effective_output_dir,
        doctor_command=doctor_command or _share_doctor_command(None),
    )
    written_files: list[str] = []
    if generated_quickstart:
        written_files.extend(
            [
                str(generated_quickstart["config"]),
                str(generated_quickstart["policy"]),
                str(generated_quickstart["traces"]),
            ]
        )
    if write:
        written_files.extend(_write_tunnel_init_files(effective_output_dir, files, force=force))

    share_target = provider_plugin.share_target
    initial_config_missing = config_result["ok"] is not True
    next_steps = []
    if generated_quickstart:
        next_steps.append(f"Review or edit the generated upstream in `{generated_quickstart['config']}`.")
    next_steps.extend(
        [
            f"Start snulbug with `snulbug mcp share run --config {config_path}`.",
            "Run the provider command or config generated by this init plan.",
            f"Run `{plan['doctor']['command']}` before sharing the {share_target}.",
        ]
    )
    return {
        "ok": True,
        "provider": provider,
        "config": str(config_path) if config_path is not None else None,
        "config_generated": bool(generated_quickstart),
        "initial_config_missing": initial_config_missing,
        "local_origin": origin,
        "local_url": endpoint,
        "public_url": public_endpoint,
        "token_env": token_env,
        "output_dir": str(effective_output_dir),
        "quickstart": generated_quickstart,
        "commands": plan["commands"],
        "traffic_policy": plan.get("traffic_policy"),
        "bridge": plan.get("bridge"),
        "client": plan["client"],
        "doctor": plan["doctor"],
        "files": files,
        "written_files": written_files,
        "next_steps": next_steps,
    }


def format_tunnel_init_report(result: Mapping[str, Any]) -> str:
    """Render provider setup as copy-pasteable Markdown."""

    provider = str(result.get("provider"))
    provider_plugin = get_tunnel_provider(provider)
    remote_label = provider_plugin.remote_label
    public_url = str(result.get("public_url") or "")
    displayed_public_url = _display_public_endpoint(provider, public_url)
    lines = [
        "# snulbug MCP share provider setup",
        "",
        f"Provider: {provider}",
        f"Local origin: {result.get('local_origin')}",
        f"Local MCP URL: {result.get('local_url')}",
        f"{remote_label}: {displayed_public_url}",
        "",
        "## Commands",
    ]
    for command in result.get("commands", []):
        lines.extend(
            [
                f"### {command['title']}",
                "",
                str(command.get("description", "")),
                "",
                "```bash",
                str(command["command"]),
                "```",
                "",
            ]
        )

    token_env = str(result.get("token_env") or DEFAULT_TUNNEL_TOKEN_ENV)
    lines.extend(
        [
            "## Token",
            "",
            "The generated starter policy uses `local-dev-secret` by default.",
            "",
            "```bash",
            f"export {token_env}=local-dev-secret",
            "```",
            "",
        ]
    )

    if _is_default_public_endpoint(provider, public_url):
        lines.extend(_default_public_url_report_lines(provider))

    quickstart = result.get("quickstart")
    if isinstance(quickstart, Mapping):
        lines.extend(
            [
                "## Generated snulbug config",
                "",
                f"Config: `{quickstart.get('config')}`",
                f"Policy: `{quickstart.get('policy')}`",
                f"Traces: `{quickstart.get('traces')}`",
                "",
                "The generated proxy config points at `http://127.0.0.1:9000` by default. "
                "Edit the `upstream` value if your local MCP server listens somewhere else.",
                "",
            ]
        )

    doctor = result.get("doctor", {})
    if doctor:
        lines.extend(["## Verify", "", "```bash", str(doctor.get("command", "")), "```", ""])

    client = result.get("client", {})
    if client:
        client_url = _display_public_endpoint(provider, str(client.get("url") or ""))
        lines.extend(
            [
                "## MCP client",
                "",
                f"URL: `{client_url}`",
                "",
                "Headers:",
            ]
        )
        for name, value in dict(client.get("headers", {})).items():
            lines.append(f"- `{name}: {value}`")
        lines.append("")

    written_files = result.get("written_files", [])
    if written_files:
        lines.extend(["## Written files"])
        for path in written_files:
            lines.append(f"- `{path}`")
        lines.append("")

    next_steps = result.get("next_steps", [])
    if next_steps:
        lines.extend(["## Next steps"])
        for step in next_steps:
            lines.append(f"- {step}")

    return "\n".join(lines).rstrip()


def doctor_tunnel(
    *,
    provider: str = "generic",
    url: str | None = None,
    local_url: str | None = None,
    config: str | Path | None = None,
    headers: Mapping[str, str] | None = None,
    path: str = DEFAULT_MCP_PATH,
    timeout: float = 5.0,
    auth_failure_statuses: Sequence[int] = DEFAULT_AUTH_FAILURE_STATUSES,
) -> dict[str, Any]:
    """Run tunnel-safety probes against a snulbug MCP proxy."""

    provider_plugin = get_tunnel_provider(provider)
    provider = provider_plugin.name
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    headers = dict(headers or {})
    auth_failure_statuses = tuple(int(status) for status in auth_failure_statuses)
    checks: list[dict[str, Any]] = []
    probes: dict[str, Any] = {}
    recommendations: list[str] = []

    config_result = _load_config(config)
    proxy_config = config_result.get("proxy_config")
    if config_result["path"] is not None:
        _add_check(
            checks,
            "config.loaded",
            config_result["ok"],
            config_result["message"],
            severity="error" if config_result["explicit"] else "warning",
            details={"config": str(config_result["path"])},
        )

    if local_url is None and isinstance(proxy_config, Mapping):
        local_url = f"http://{proxy_config['host']}:{proxy_config['port']}{_normalize_path(path)}"
    public_url = _normalize_url(url, path) if url else None
    local_url = _normalize_url(local_url, path) if local_url else None

    if public_url is None and local_url is None:
        _add_check(
            checks,
            "target.url_present",
            False,
            "pass --url, --local-url, or run from a directory containing snulbug.toml",
        )

    _config_safety_checks(checks, proxy_config, public_url=public_url)

    log_stats_before = _log_stats(proxy_config)
    if local_url:
        _run_target_checks(
            checks,
            probes,
            target="local",
            url=local_url,
            headers=headers,
            timeout=timeout,
            auth_failure_statuses=auth_failure_statuses,
        )
    else:
        _add_check(checks, "local.url_present", None, "no local URL was provided or inferred")

    if public_url:
        public_auth_probe = _run_target_checks(
            checks,
            probes,
            target="public",
            url=public_url,
            headers=headers,
            timeout=timeout,
            auth_failure_statuses=auth_failure_statuses,
        )
        _provider_hint_check(checks, provider=provider, url=public_url, probe=public_auth_probe)
    else:
        _add_check(checks, "public.url_present", None, "no public tunnel URL was provided")

    _log_checks(checks, proxy_config, before=log_stats_before, after=_log_stats(proxy_config))
    summary = _summary(checks)
    recommendations.extend(_recommendations(checks, headers=headers, public_url=public_url))

    return {
        "ok": summary["failed"] == 0,
        "provider": provider,
        "url": public_url,
        "local_url": local_url,
        "config": str(config_result["path"]) if config_result["path"] is not None else None,
        "checks": checks,
        "summary": summary,
        "recommendations": recommendations,
        "probes": probes,
    }


def format_tunnel_doctor_report(result: Mapping[str, Any]) -> str:
    """Render share exposure check results as readable Markdown."""

    provider = str(result.get("provider", "generic"))
    provider_plugin = get_tunnel_provider(provider)
    remote_label = "Client bridge URL" if provider_plugin.remote_label.startswith("Client bridge") else "Public URL"
    lines = [
        "# snulbug mcp share doctor",
        "",
        f"Provider: {provider}",
        f"Local URL: {result.get('local_url') or '(not checked)'}",
        f"{remote_label}: {result.get('url') or '(not checked)'}",
        "",
        "## Checks",
    ]
    for check in result.get("checks", []):
        status = str(check.get("status", "unknown"))
        lines.append(f"- [{status}] {check.get('id')}: {check.get('message')}")

    summary = result.get("summary", {})
    lines.extend(
        [
            "",
            "## Summary",
            (
                f"Passed: {summary.get('passed', 0)} | Failed: {summary.get('failed', 0)} | "
                f"Warnings: {summary.get('warnings', 0)} | Skipped: {summary.get('skipped', 0)}"
            ),
        ]
    )

    recommendations = result.get("recommendations", [])
    if recommendations:
        lines.extend(["", "## Recommendations"])
        for recommendation in recommendations:
            lines.append(f"- {recommendation}")
    return "\n".join(lines)


def _infer_local_endpoint(
    local_url: str | None,
    proxy_config: Any,
    path: str,
) -> str:
    if local_url:
        return _normalize_url(local_url, path)
    if isinstance(proxy_config, Mapping):
        return _normalize_url(f"http://{proxy_config['host']}:{proxy_config['port']}{_normalize_path(path)}", path)
    defaults = DEFAULT_MCP_PROXY_CONFIG
    return _normalize_url(f"http://{defaults['host']}:{defaults['port']}{_normalize_path(path)}", path)


def _origin_from_endpoint(endpoint: str, path: str) -> str:
    parsed = urlsplit(endpoint)
    normalized_path = _normalize_path(path)
    endpoint_path = parsed.path or "/"
    if endpoint_path == normalized_path:
        origin_path = ""
    elif endpoint_path.endswith(normalized_path):
        origin_path = endpoint_path[: -len(normalized_path)] or ""
    else:
        origin_path = endpoint_path.rstrip("/")
    return urlunsplit(parsed._replace(path=origin_path, query="", fragment="")).rstrip("/")


def _public_endpoint(
    provider: str,
    *,
    public_url: str | None,
    hostname: str | None,
    path: str,
) -> str:
    return get_tunnel_provider(provider).public_endpoint(public_url=public_url, hostname=hostname, path=path)


def _url_origin(value: str) -> str:
    parsed = urlsplit(value)
    return urlunsplit(parsed._replace(path="", query="", fragment="")).rstrip("/")


def _ngrok_internal_endpoint_url(value: str | None) -> str:
    endpoint = value or DEFAULT_NGROK_INTERNAL_URL
    parsed = urlsplit(endpoint)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("ngrok internal endpoint URL must be an absolute https:// URL")
    if not parsed.hostname.endswith(".internal"):
        raise ValueError("ngrok internal endpoint hostname must end with .internal")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("ngrok internal endpoint URL must not include a path, query, or fragment")
    return _url_origin(endpoint)


def _tailscale_target(origin: str) -> str:
    parsed = urlsplit(origin)
    if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"} and not parsed.path:
        return str(parsed.port or 80)
    return origin


def _shell_print_command(lines: Sequence[str]) -> str:
    quoted = " ".join(shlex.quote(line) for line in lines)
    return f"printf '%s\\n' {quoted}"


def _shell_command(argv: Sequence[str]) -> str:
    return " ".join(shlex.quote(str(part)) for part in argv)


def _pinggy_target(origin: str) -> str:
    target = _host_port_from_origin(origin)
    host = "localhost" if target["host"] in {"127.0.0.1", "::1"} else str(target["host"])
    return f"{host}:{target['port']}"


def _host_port_from_origin(origin: str) -> dict[str, Any]:
    parsed = urlsplit(origin)
    return {
        "host": parsed.hostname or "127.0.0.1",
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
    }


def _share_doctor_command(share_dir: str | Path | None) -> str:
    if share_dir is None:
        return "snulbug mcp share doctor <share-directory>"
    return f"snulbug mcp share doctor {_shell_path(share_dir)}"


def _is_default_public_endpoint(provider: str, value: str) -> bool:
    return get_tunnel_provider(provider).is_default_public_endpoint(value)


def _display_public_endpoint(provider: str, public_endpoint: str) -> str:
    return get_tunnel_provider(provider).display_public_endpoint(public_endpoint)


def display_tunnel_public_endpoint(provider: str, public_endpoint: str) -> str:
    """Return the copy-paste display URL for a tunnel endpoint."""

    return _display_public_endpoint(provider, public_endpoint)


def _default_public_url_report_lines(provider: str) -> list[str]:
    return get_tunnel_provider(provider).default_public_url_report_lines()


def _tunnel_init_files(
    provider: str,
    *,
    origin: str,
    endpoint: str,
    public_endpoint: str,
    token_env: str,
    plan: Mapping[str, Any],
    config_path: str | Path,
    output_dir: str | Path,
    doctor_command: str,
) -> list[dict[str, str]]:
    provider_plugin = get_tunnel_provider(provider)
    context = TunnelProviderContext(
        origin=origin,
        endpoint=endpoint,
        public_endpoint=public_endpoint,
        token_env=token_env,
        config_path=config_path,
        output_dir=output_dir,
        doctor_command=doctor_command,
    )
    files = [
        {
            "path": "README.md",
            "kind": "markdown",
            "contents": _tunnel_readme(
                provider,
                origin=origin,
                endpoint=endpoint,
                public_endpoint=public_endpoint,
                token_env=token_env,
                plan=plan,
            ),
        }
    ]
    files.extend(provider_plugin.init_files(context, plan))
    return files


def _shell_path(path: str | Path) -> str:
    return shlex.quote(str(path))


def _write_tunnel_init_files(output_dir: Path, files: Sequence[Mapping[str, str]], *, force: bool) -> list[str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for file_spec in files:
        relative = Path(file_spec["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"invalid provider setup file path: {relative}")
        target = output_dir / relative
        if target.exists() and not force:
            raise FileExistsError(f"provider setup output already exists: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(file_spec["contents"], encoding="utf-8")
        written.append(str(target))
    return written


def _tunnel_readme(
    provider: str,
    *,
    origin: str,
    endpoint: str,
    public_endpoint: str,
    token_env: str,
    plan: Mapping[str, Any],
) -> str:
    command_sections = []
    for command in plan.get("commands", []):
        command_sections.append(
            "\n".join(
                [
                    f"## {command['title']}",
                    "",
                    str(command.get("description", "")),
                    "",
                    "```bash",
                    str(command["command"]),
                    "```",
                ]
            )
        )
    doctor = plan["doctor"]["command"]
    provider_notes = _provider_readme_notes(provider, plan)
    commands = "\n\n".join(command_sections)
    provider_plugin = get_tunnel_provider(provider)
    remote_label = provider_plugin.remote_label
    displayed_public_endpoint = _display_public_endpoint(provider, public_endpoint)
    public_url_notes = (
        "\n".join(_default_public_url_report_lines(provider))
        if _is_default_public_endpoint(provider, public_endpoint)
        else ""
    )
    bridge_like = provider in {"holepunch", "ssh"}
    verify_title = "Verify before sharing bridge details" if bridge_like else "Verify before sharing"
    final_instruction = (
        f"Point MCP clients at the {provider_plugin.share_target} only after `snulbug mcp share doctor` passes.\n"
    )
    return (
        f"# snulbug {provider} share provider setup\n\n"
        f"Local snulbug origin: `{origin}`\n\n"
        f"Local MCP URL: `{endpoint}`\n\n"
        f"{remote_label}: `{displayed_public_endpoint}`\n\n"
        "Set the bearer token before running doctor or configuring an MCP client:\n\n"
        "```bash\n"
        f"export {token_env}=local-dev-secret\n"
        "```\n\n"
        f"{public_url_notes}"
        f"{commands}\n\n"
        f"{provider_notes}"
        f"## {verify_title}\n\n"
        "```bash\n"
        f"{doctor}\n"
        "```\n\n"
        f"{final_instruction}"
    )


def _provider_readme_notes(provider: str, plan: Mapping[str, Any]) -> str:
    return get_tunnel_provider(provider).readme_notes(plan)


def _ngrok_readme_notes(plan: Mapping[str, Any]) -> str:
    traffic_policy = plan.get("traffic_policy")
    if not isinstance(traffic_policy, Mapping):
        return ""
    checks = "\n".join(f"- {check}" for check in traffic_policy.get("checks", []))
    bridge = plan.get("bridge") if isinstance(plan.get("bridge"), Mapping) else {}
    internal_url = bridge.get("internal_url") or traffic_policy.get("internal_endpoint") or DEFAULT_NGROK_INTERNAL_URL
    endpoint_name = bridge.get("endpoint_name") or DEFAULT_NGROK_INTERNAL_ENDPOINT_NAME
    agent_config = bridge.get("agent_config") or "ngrok-agent.yml"
    route_notes = ""
    if traffic_policy.get("http_routes"):
        routes = "\n".join(f"- `{route['prefix']}` -> `{route['upstream']}`" for route in traffic_policy["http_routes"])
        route_notes = (
            "### Shared HTTP routes\n\n"
            f"{routes}\n\n"
            "These paths share the tunnel but bypass MCP authentication, leases, Lua, and MCP recording. "
            "Each backend owns its authentication. The MCP edge guards apply only to the MCP endpoint.\n\n"
        )
    return (
        "## Ngrok MCP gateway\n\n"
        "The generated ngrok setup follows the Cloud Endpoint plus private internal "
        "Agent Endpoint pattern from ngrok's MCP gateway guidance:\n\n"
        f"- Internal Agent Endpoint: `{internal_url}`\n"
        f"- Agent endpoint name: `{endpoint_name}`\n"
        f"- Agent config: `{agent_config}`\n"
        f"- Cloud Endpoint Traffic Policy: `{traffic_policy.get('path')}`\n\n"
        "Replace `YOUR_NGROK_AUTHTOKEN` in the generated agent config or merge the "
        "endpoint block into your existing ngrok v3 config. Create or choose the "
        "public ngrok Cloud Endpoint for your MCP URL, then attach the generated "
        "Traffic Policy to that Cloud Endpoint.\n\n"
        "The policy is a coarse edge guard for local-dev MCP traffic:\n\n"
        f"{checks}\n\n"
        "Snulbug remains the MCP-aware authorization, lease, recording, audit, and "
        "response-policy boundary behind ngrok.\n\n"
        "The Cloud Endpoint captures the original public host and scheme before forwarding, "
        "replacing caller-supplied origin/audit headers. Keep its exact public origin aligned with "
        "`mcp.proxy.tunnel_public_url`. Snulbug uses that configured origin for forwarded URL headers; "
        "HTTP mounts can also set `preserve_host = true` for apps that need the public Host header. "
        "Changing the public URL requires updating and reattaching the generated policy.\n\n"
        f"{route_notes}"
    )


def _ssh_readme_notes(plan: Mapping[str, Any]) -> str:
    bridge = plan.get("bridge") if isinstance(plan.get("bridge"), Mapping) else {}
    ssh_target = bridge.get("ssh_target") or DEFAULT_SSH_TARGET
    remote_bind = bridge.get("remote_bind") or DEFAULT_SSH_REMOTE_BIND
    remote_port = bridge.get("remote_port") or 18080
    local_host = bridge.get("local_host") or "127.0.0.1"
    local_port = bridge.get("local_port") or 8080
    client_url = bridge.get("client_url") or f"http://127.0.0.1:{remote_port}/mcp"
    return (
        "## Plain SSH reverse tunnel\n\n"
        "This provider uses OpenSSH only. It does not create a public SaaS tunnel. "
        "The generated command opens a reverse tunnel from the SSH host back to the local snulbug gateway:\n\n"
        f"- SSH target: `{ssh_target}`\n"
        f"- Remote bind: `{remote_bind}:{remote_port}`\n"
        f"- Local target: `{local_host}:{local_port}`\n"
        f"- MCP client URL from the SSH host: `{client_url}`\n\n"
        "The default remote bind is `127.0.0.1`, so the MCP URL is reachable from the SSH host itself. "
        "To expose the remote port to other machines, you must intentionally change the bind address and "
        "allow it in the SSH server configuration, for example with `GatewayPorts clientspecified`.\n\n"
        "The command uses `BatchMode=yes`; make sure key-based SSH auth works before starting it from the "
        "web console.\n\n"
    )


def _ssh_tunnel_script(command: str, bridge: Mapping[str, Any]) -> str:
    client_url = bridge.get("client_url") or "http://127.0.0.1:18080/mcp"
    return (
        "#!/usr/bin/env sh\n"
        "set -eu\n"
        "\n"
        "# Generated by snulbug for a plain reverse SSH MCP tunnel.\n"
        f"# Client MCP URL from the SSH host: {client_url}\n"
        "# The remote bind defaults to 127.0.0.1 for safety.\n"
        "\n"
        f"exec {command}\n"
    )


def _holepunch_readme_notes(plan: Mapping[str, Any]) -> str:
    bridge = plan.get("bridge", {})
    client = plan.get("client", {})
    headers = dict(client.get("headers", {})) if isinstance(client, Mapping) else {}
    authorization = headers.get("Authorization", "Bearer ${SNULBUG_TOKEN}")
    client_url = client.get("url", "http://127.0.0.1:18080/mcp") if isinstance(client, Mapping) else ""
    client_port = bridge.get("client_port", 18080) if isinstance(bridge, Mapping) else 18080
    server_config = bridge.get("server_config", "hypertele-server.json") if isinstance(bridge, Mapping) else ""
    client_config = bridge.get("client_config", "hypertele-client.json") if isinstance(bridge, Mapping) else ""
    return (
        "## Holepunch peer bridge\n\n"
        "This provider is experimental. It uses Hypertele as a private Holepunch peer "
        "bridge, not as a public HTTPS tunnel. The MCP client talks to a local port on "
        "the client machine, and snulbug still enforces bearer auth, policy, audit, "
        "response controls, and optional leases.\n\n"
        f"- Server-side config: `{server_config}`\n"
        f"- Client-side config: `{client_config}`\n"
        f"- Client MCP URL: `{client_url}`\n\n"
        "Install Hypertele on both machines, then replace the placeholder seed and "
        "peer keys in the generated JSON files before running the bridge. If your "
        "Hypertele version expects the private server seed through `-s`, keep the "
        "generated config as documentation and pass that seed on the client command "
        "line.\n\n"
        "Point MCP clients at the client-side local bridge and keep the snulbug bearer "
        "header:\n\n"
        "```text\n"
        f"{client_url}\n"
        f"Authorization: {authorization}\n"
        "```\n\n"
        "The recommended quickstart defaults require task leases for MCP tool calls:\n\n"
        "```toml\n"
        'tunnel_provider = "holepunch"\n'
        f'tunnel_public_url = "{client_url}"\n'
        'lease_file = "leases.json"\n'
        "lease_required = true\n"
        'lease_header = "x-snulbug-lease"\n'
        "```\n\n"
        "Create a short-lived lease for the bounded task before handing the URL to an agent:\n\n"
        "```bash\n"
        "snulbug mcp share lease create \\\n"
        "  --file leases.json \\\n"
        '  --task "Holepunch MCP peer session" \\\n'
        "  --allow-tool safe_read_file \\\n"
        "  --allow-tool list_project_files \\\n"
        "  --ttl 30m\n"
        "```\n\n"
        "Then send the returned lease token with tool-call requests:\n\n"
        "```text\n"
        "x-snulbug-lease: <lease token>\n"
        "```\n\n"
        "Run `snulbug mcp share doctor` from a machine where the client-side Hypertele "
        f"bridge is listening on port `{client_port}`.\n\n"
    )


def _tailscale_readme_notes(plan: Mapping[str, Any]) -> str:
    client = plan.get("client", {})
    headers = dict(client.get("headers", {})) if isinstance(client, Mapping) else {}
    authorization = headers.get("Authorization", "Bearer ${SNULBUG_TOKEN}")
    return (
        "## Tailscale Funnel bearer + lease recipe\n\n"
        "Tailscale Funnel gets public HTTPS traffic to this machine; snulbug is still "
        "the MCP authorization boundary. Keep the `tunnel-safe` preset for public "
        "Funnel URLs and require clients to send the bearer header:\n\n"
        "```text\n"
        f"Authorization: {authorization}\n"
        "```\n\n"
        "The generated quickstart defaults require task leases for MCP tool calls:\n\n"
        "```toml\n"
        'lease_file = "leases.json"\n'
        "lease_required = true\n"
        'lease_header = "x-snulbug-lease"\n'
        "```\n\n"
        "Create a short-lived lease for the bounded task before handing the URL to an agent:\n\n"
        "```bash\n"
        "snulbug mcp share lease create \\\n"
        "  --file leases.json \\\n"
        '  --task "Tailscale Funnel MCP session" \\\n'
        "  --allow-tool safe_read_file \\\n"
        "  --allow-tool list_project_files \\\n"
        "  --ttl 30m\n"
        "```\n\n"
        "Send the returned lease token with tool-call requests:\n\n"
        "```text\n"
        "x-snulbug-lease: <lease token>\n"
        "```\n\n"
        "To run bearer-only, explicitly set `lease_required = false`; revoked or invalid "
        "presented lease headers are still rejected.\n\n"
    )


def _hypertele_server_config() -> str:
    return (
        json.dumps(
            {
                "seed": "REPLACE_WITH_32_BYTE_SERVER_SEED",
                "allow": ["REPLACE_WITH_CLIENT_PEER_KEY"],
            },
            indent=2,
        )
        + "\n"
    )


def _hypertele_client_config() -> str:
    return json.dumps({"peer": "REPLACE_WITH_SERVER_PEER_KEY_OR_PRIVATE_SEED"}, indent=2) + "\n"


def _cloudflared_config(origin: str, public_endpoint: str) -> str:
    hostname = urlsplit(public_endpoint).hostname or DEFAULT_CLOUDFLARE_TUNNEL_HOST
    return (
        "tunnel: snulbug-mcp\n"
        "credentials-file: /path/to/snulbug-mcp-credentials.json\n"
        "\n"
        "ingress:\n"
        f"  - hostname: {hostname}\n"
        f"    service: {origin}\n"
        "  - service: http_status:404\n"
    )


def _ngrok_agent_config(origin: str, *, internal_url: str, endpoint_name: str) -> str:
    return (
        "# Generated by snulbug for ngrok's MCP gateway pattern.\n"
        "# Replace YOUR_NGROK_AUTHTOKEN or merge this endpoint into your existing ngrok v3 config.\n"
        "version: 3\n"
        "agent:\n"
        "  authtoken: YOUR_NGROK_AUTHTOKEN\n"
        "endpoints:\n"
        f"  - name: {_yaml_string(endpoint_name)}\n"
        f"    url: {_yaml_string(internal_url)}\n"
        "    description: Private internal Agent Endpoint for the local snulbug MCP gateway.\n"
        "    upstream:\n"
        f"      url: {_yaml_string(origin)}\n"
    )


def _ngrok_traffic_policy(
    public_endpoint: str,
    *,
    internal_url: str,
    http_routes: Sequence[Mapping[str, Any]] = (),
    auth_mode: str = "bearer",
    resource_metadata_path: str = "/.well-known/oauth-protected-resource",
) -> str:
    mcp_path = urlsplit(public_endpoint).path or DEFAULT_MCP_PATH
    public_url = _normalize_url(public_endpoint, mcp_path)
    origin = public_origin(public_url)
    assert origin is not None
    authority_pattern = "(?i)^" + re.escape(origin.authority)
    if origin.port == (443 if origin.scheme == "https" else 80):
        authority_pattern += f"(?::{origin.port})?"
    authority_pattern += "$"
    origin_mismatch = (
        f"!req.host.matches({json.dumps(authority_pattern)}) || "
        f"!req.url.authority.matches({json.dumps(authority_pattern)}) || "
        f"req.url.scheme != {json.dumps(origin.scheme)}"
    )
    allowed_paths = [f"req.url.path == {json.dumps(mcp_path)}"]
    oauth = auth_mode in {"oauth-resource", "enterprise-managed"}
    if oauth:
        allowed_paths.append(f"req.url.path == {json.dumps(resource_metadata_path)}")
    for route in http_routes:
        prefix = str(route["prefix"])
        allowed_paths.extend(
            [
                f"req.url.path == {json.dumps(prefix)}",
                f"req.url.path.startsWith({json.dumps(prefix + '/')})",
            ]
        )
    mcp_guard = f"      - {_yaml_string(allowed_paths[0])}\n" if http_routes or oauth else ""
    path_rule_name = "Hide unregistered paths" if http_routes or oauth else "Hide non-MCP paths"
    expressions = {
        "non_mcp_path": f"!({' || '.join(allowed_paths)})"
        if http_routes or oauth
        else f"req.url.path != {json.dumps(mcp_path)}",
        "missing_authorization": "!hasReqHeader('Authorization')",
        "invalid_bearer": "!getReqHeader('Authorization').exists(v, v.matches('^Bearer .+'))",
        "disallowed_method": "!(req.method in ['GET', 'POST', 'OPTIONS', 'DELETE'])",
        "invalid_post_content_type": (
            "req.method == 'POST' && "
            "!getReqHeader('Content-Type').exists(v, v.matches('(?i)^application/json($|[; ])'))"
        ),
    }
    auth_rules = (
        ""
        if oauth
        else (
            "  - name: Require Authorization header\n"
            "    expressions:\n"
            f"{mcp_guard}"
            f"      - {_yaml_string(expressions['missing_authorization'])}\n"
            "    actions:\n"
            "      - type: deny\n"
            "        config:\n"
            "          status_code: 401\n"
            "  - name: Require Bearer Authorization value\n"
            "    expressions:\n"
            f"{mcp_guard}"
            f"      - {_yaml_string(expressions['invalid_bearer'])}\n"
            "    actions:\n"
            "      - type: deny\n"
            "        config:\n"
            "          status_code: 401\n"
        )
    )
    return (
        "# Generated by snulbug for an ngrok public Cloud Endpoint.\n"
        "# This is a coarse ngrok edge guard; snulbug still performs MCP-aware\n"
        "# authorization, replay recording, auditing, and response policy behind it.\n"
        "on_http_request:\n"
        "  - name: Capture the original public origin\n"
        "    actions:\n"
        "      - type: set-vars\n"
        "        config:\n"
        "          vars:\n"
        '            - snulbug_original_host: "${req.host}"\n'
        '            - snulbug_original_proto: "${req.url.scheme}"\n'
        "  - name: Require the configured public origin\n"
        "    expressions:\n"
        f"      - {_yaml_string(origin_mismatch)}\n"
        "    actions:\n"
        "      - type: deny\n"
        "        config:\n"
        "          status_code: 421\n"
        "  - name: Add snulbug tunnel audit headers\n"
        "    actions:\n"
        "      - type: remove-headers\n"
        "        config:\n"
        "          headers:\n"
        "            - forwarded\n"
        "            - x-forwarded-host\n"
        "            - x-forwarded-proto\n"
        "            - x-forwarded-port\n"
        "            - x-forwarded-prefix\n"
        "            - x-forwarded-for\n"
        "            - x-original-host\n"
        "            - x-original-proto\n"
        "            - x-snulbug-original-host\n"
        "            - x-snulbug-original-proto\n"
        "            - x-snulbug-tunnel-provider\n"
        "            - x-snulbug-traffic-policy\n"
        "            - x-snulbug-public-url\n"
        "            - x-snulbug-edge-client-ip\n"
        "      - type: add-headers\n"
        "        config:\n"
        "          headers:\n"
        '            x-snulbug-tunnel-provider: "ngrok"\n'
        '            x-snulbug-traffic-policy: "ngrok-mcp-v1"\n'
        f"            x-snulbug-public-url: {_yaml_string(public_url)}\n"
        '            x-snulbug-edge-client-ip: "${conn.client_ip}"\n'
        '            x-snulbug-original-host: "${vars.snulbug_original_host}"\n'
        '            x-snulbug-original-proto: "${vars.snulbug_original_proto}"\n'
        f"  - name: {path_rule_name}\n"
        "    expressions:\n"
        f"      - {_yaml_string(expressions['non_mcp_path'])}\n"
        "    actions:\n"
        "      - type: deny\n"
        "        config:\n"
        "          status_code: 404\n"
        f"{auth_rules}"
        "  - name: Restrict MCP HTTP methods\n"
        "    expressions:\n"
        f"{mcp_guard}"
        f"      - {_yaml_string(expressions['disallowed_method'])}\n"
        "    actions:\n"
        "      - type: deny\n"
        "        config:\n"
        "          status_code: 405\n"
        "  - name: Require JSON POST bodies\n"
        "    expressions:\n"
        f"{mcp_guard}"
        f"      - {_yaml_string(expressions['invalid_post_content_type'])}\n"
        "    actions:\n"
        "      - type: deny\n"
        "        config:\n"
        "          status_code: 415\n"
        "  - name: Forward allowed MCP traffic to the private snulbug Agent Endpoint\n"
        "    actions:\n"
        "      - type: forward-internal\n"
        "        config:\n"
        f"          url: {_yaml_string(internal_url)}\n"
    )


def _yaml_string(value: str) -> str:
    return json.dumps(value)


def _run_target_checks(
    checks: list[dict[str, Any]],
    probes: dict[str, Any],
    *,
    target: str,
    url: str,
    headers: Mapping[str, str],
    timeout: float,
    auth_failure_statuses: Sequence[int],
) -> HttpProbe | None:
    unauthenticated = _post_json(url, headers={}, timeout=timeout)
    probes[f"{target}.unauthenticated"] = unauthenticated.to_dict()
    reachable = unauthenticated.error is None
    _add_check(
        checks,
        f"{target}.reachable",
        reachable,
        f"{target} URL accepted an HTTP connection" if reachable else f"{target} URL failed: {unauthenticated.error}",
        details={"error": unauthenticated.error, "status": unauthenticated.status},
    )
    if not reachable:
        _add_check(
            checks,
            f"{target}.unauthenticated_blocked",
            None,
            f"{target} unauthenticated MCP request skipped because the URL was unreachable",
            details={"expected_statuses": list(auth_failure_statuses), "error": unauthenticated.error},
        )
        _add_check(
            checks,
            f"{target}.authenticated_mcp_round_trip",
            None,
            f"{target} authenticated tools/list round trip skipped because the URL was unreachable",
            details={"error": unauthenticated.error},
        )
        return None
    blocked = reachable and unauthenticated.status in auth_failure_statuses
    _add_check(
        checks,
        f"{target}.unauthenticated_blocked",
        blocked,
        (
            f"{target} unauthenticated MCP request was blocked with status {unauthenticated.status}"
            if blocked
            else f"{target} unauthenticated MCP request was not blocked by the policy proxy"
        ),
        details={"expected_statuses": list(auth_failure_statuses), "status": unauthenticated.status},
    )

    if not headers:
        _add_check(
            checks,
            f"{target}.authenticated_mcp_round_trip",
            None,
            "no auth headers were supplied; pass --token or --header to test authenticated MCP traffic",
        )
        return None

    authenticated = _post_json(url, headers=headers, timeout=timeout)
    probes[f"{target}.authenticated"] = authenticated.to_dict()
    mcp_ok = _is_successful_mcp_probe(authenticated)
    _add_check(
        checks,
        f"{target}.authenticated_mcp_round_trip",
        mcp_ok,
        (
            f"{target} authenticated tools/list round trip succeeded"
            if mcp_ok
            else f"{target} authenticated tools/list round trip failed"
        ),
        details={"status": authenticated.status, "error": authenticated.error},
    )
    return authenticated


def _post_json(url: str, *, headers: Mapping[str, str], timeout: float) -> HttpProbe:
    parsed = urlsplit(url)
    body = json.dumps(_DOCTOR_REQUEST, separators=(",", ":")).encode("utf-8")
    request_headers = {
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
        "user-agent": "snulbug-tunnel-doctor",
        **dict(headers),
    }
    connection_class = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    connection = connection_class(parsed.hostname, parsed.port, timeout=timeout)
    target = _request_target(parsed)
    try:
        connection.request("POST", target, body=body, headers=request_headers)
        response = connection.getresponse()
        response_body = response.read()
        decoded = response_body.decode("utf-8", errors="replace")
        return HttpProbe(
            url=url,
            status=int(response.status),
            headers=_response_headers(response.getheaders()),
            body_size=len(response_body),
            body_sample=decoded[:500],
            json_body=_parse_json(decoded),
        )
    except Exception as exc:
        return HttpProbe(url=url, status=None, headers={}, body_size=0, body_sample="", json_body=None, error=str(exc))
    finally:
        connection.close()


def _normalize_url(value: str | None, path: str) -> str:
    if not value:
        raise ValueError("URL must not be empty")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL must be an absolute http:// or https:// URL")
    if parsed.path in {"", "/"}:
        parsed = parsed._replace(path=_normalize_path(path))
    return urlunsplit(parsed._replace(fragment=""))


def _scope_headers(scope: Mapping[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_name, raw_value in scope.get("headers", []):
        name = _decode_header(raw_name).lower()
        value = _decode_header(raw_value)
        if name in headers:
            headers[name] = f"{headers[name]}, {value}"
        else:
            headers[name] = value
    return headers


def _decode_header(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return str(value)


def _public_url_from_headers(scope: Mapping[str, Any], headers: Mapping[str, str]) -> str | None:
    host = headers.get("x-forwarded-host") or headers.get("host")
    if not host:
        return None
    proto = headers.get("x-forwarded-proto") or str(scope.get("scheme", "http"))
    path = str(scope.get("path", "/"))
    return f"{proto}://{host}{path}"


def _host_from_url(value: str | None) -> str | None:
    if not value:
        return None
    parsed = urlsplit(value)
    return parsed.hostname


def is_tailscale_hostname(hostname: str | None) -> bool:
    """Recognize DNS names within the ts.net domain, not provider identity."""
    host = (hostname or "").lower().removesuffix(".")
    return (
        len(host) <= 253
        and host.endswith(".ts.net")
        and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split("."))
    )


def _infer_tunnel_provider(headers: Mapping[str, str], public_url: str | None) -> str:
    explicit_provider = headers.get("x-snulbug-tunnel-provider", "").lower()
    if explicit_provider in list_tunnel_providers():
        return explicit_provider
    for provider in _TUNNEL_PROVIDER_REGISTRY.values():
        if provider.name == "generic":
            continue
        if provider.matches_request(headers, public_url):
            return provider.name
    return "generic"


def _forwarded_chain(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _scope_client(scope: Mapping[str, Any]) -> dict[str, Any] | None:
    client = scope.get("client")
    if not isinstance(client, Sequence) or isinstance(client, str | bytes | bytearray) or not client:
        return None
    result: dict[str, Any] = {"host": client[0]}
    if len(client) > 1:
        result["port"] = client[1]
    return result


def _source_ip(headers: Mapping[str, str], scope: Mapping[str, Any]) -> str | None:
    for header in ("cf-connecting-ip", "true-client-ip", "x-real-ip", "x-snulbug-edge-client-ip"):
        if headers.get(header):
            return headers[header]
    forwarded = _forwarded_chain(headers.get("x-forwarded-for"))
    if forwarded:
        return forwarded[0]
    client = _scope_client(scope)
    if client and client.get("host"):
        return str(client["host"])
    return None


def _edge_request_id(provider: str, headers: Mapping[str, str]) -> str | None:
    if provider == "cloudflare":
        return headers.get("cf-ray")
    if provider == "ngrok":
        return headers.get("x-ngrok-request-id") or headers.get("ngrok-request-id")
    if provider == "pinggy":
        return headers.get("x-request-id") or headers.get("x-correlation-id")
    if provider == "holepunch":
        return headers.get("x-snulbug-bridge-id")
    return (
        headers.get("x-request-id")
        or headers.get("x-correlation-id")
        or headers.get("traceparent")
        or headers.get("cf-ray")
    )


def _normalize_path(path: str) -> str:
    return path if path.startswith("/") else f"/{path}"


def _request_target(parsed: SplitResult) -> str:
    path = parsed.path or "/"
    return f"{path}?{parsed.query}" if parsed.query else path


def _response_headers(headers: Sequence[tuple[str, str]]) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in headers:
        result[name.lower()] = value
    return result


def _parse_json(value: str) -> Any:
    try:
        return json.loads(value)
    except Exception:
        return None


def _drop_empty(value: Mapping[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if item not in (None, "", [], {})}


def _is_loopback_host(value: str | None) -> bool:
    if not value:
        return False
    parsed = urlsplit(f"//{value}")
    host = parsed.hostname or value
    return host in {"127.0.0.1", "localhost", "::1"}


def _is_successful_mcp_probe(probe: HttpProbe) -> bool:
    if probe.error is not None or probe.status != 200 or not isinstance(probe.json_body, Mapping):
        return False
    if probe.json_body.get("id") == _DOCTOR_REQUEST["id"]:
        return "result" in probe.json_body or "error" in probe.json_body
    return "result" in probe.json_body or "jsonrpc" in probe.json_body


def _load_config(config: str | Path | None) -> dict[str, Any]:
    explicit = config is not None
    path = Path(config) if config is not None else Path(DEFAULT_CONFIG_PATH)
    if not path.exists():
        return {
            "ok": False if explicit else None,
            "explicit": explicit,
            "path": path if explicit else None,
            "proxy_config": None,
            "message": f"config file not found: {path}",
        }
    try:
        proxy_config = load_mcp_proxy_config(path)
    except Exception as exc:
        return {
            "ok": False,
            "explicit": explicit,
            "path": path,
            "proxy_config": None,
            "message": f"could not load config: {exc}",
        }
    return {
        "ok": True,
        "explicit": explicit,
        "path": path,
        "proxy_config": proxy_config,
        "message": f"loaded config: {path}",
    }


def _config_safety_checks(
    checks: list[dict[str, Any]],
    proxy_config: Mapping[str, Any] | None,
    *,
    public_url: str | None,
) -> None:
    if not isinstance(proxy_config, Mapping):
        _add_check(checks, "config.safe_defaults", None, "no snulbug.toml config was loaded")
        return
    severity = "error" if public_url else "warning"
    _add_check(
        checks,
        "config.redact_records",
        bool(proxy_config.get("redact_records")),
        "live replay records are redacted by default",
        severity=severity,
    )
    _add_check(
        checks,
        "config.response_redact_secrets",
        bool(proxy_config.get("response_redact_secrets")),
        "MCP responses redact likely secrets before returning to the client",
        severity=severity,
    )
    _add_check(
        checks,
        "config.tool_pinning",
        bool(proxy_config.get("tool_pinning")),
        "tools/list metadata and schemas are pinned on first sight",
        severity=severity,
    )
    _add_check(
        checks,
        "config.tool_pinning_action",
        proxy_config.get("tool_pinning_action") == "block",
        "tool pinning action is set to block",
        severity="warning",
        details={"tool_pinning_action": proxy_config.get("tool_pinning_action")},
    )
    _add_check(
        checks,
        "config.schema_validation",
        bool(proxy_config.get("schema_validation")),
        "tools/call arguments are validated against observed inputSchema values",
        severity="warning",
    )


def _provider_hint_check(
    checks: list[dict[str, Any]],
    *,
    provider: str,
    url: str,
    probe: HttpProbe | None,
) -> None:
    if provider == "generic":
        _add_check(checks, "public.provider_hint", None, "provider is generic; no provider header hint expected")
        return
    if provider == "holepunch":
        _add_check(
            checks,
            "public.provider_hint",
            None,
            "Holepunch peer bridges do not expose public hostname or edge-header hints",
            details={"transport": "hypertele"},
        )
        return
    if provider == "ssh":
        _add_check(
            checks,
            "public.provider_hint",
            None,
            "Plain SSH tunnels do not expose provider-specific edge headers",
            details={"transport": "ssh"},
        )
        return
    parsed = urlsplit(url)
    headers = dict(probe.headers) if probe is not None else {}
    hostname = parsed.hostname or ""
    header_blob = " ".join(f"{name}:{value}" for name, value in headers.items()).lower()
    if provider == "ngrok":
        ok = "ngrok" in hostname.lower() or "ngrok" in header_blob
        message = "public URL or response headers look like ngrok"
    elif provider == "cloudflare":
        ok = "cf-ray" in headers or "cloudflare" in header_blob
        message = "public response includes Cloudflare edge hints"
    elif provider == "pinggy":
        ok = "pinggy" in hostname or "pinggy" in header_blob
        message = "public URL or response headers look like Pinggy"
    else:
        ok = is_tailscale_hostname(hostname)
        message = "public URL looks like a Tailscale Funnel hostname"
    _add_check(checks, "public.provider_hint", ok, message, severity="warning", details={"hostname": hostname})


def _log_stats(proxy_config: Mapping[str, Any] | None) -> dict[str, int | None]:
    if not isinstance(proxy_config, Mapping):
        return {}
    stats: dict[str, int | None] = {}
    record_out = proxy_config.get("record_out")
    if record_out:
        path = Path(record_out)
        stats["record_out"] = path.stat().st_size if path.exists() else 0
    audit_path = _audit_event_sink_path(proxy_config)
    if audit_path is not None:
        stats["audit_jsonl"] = audit_path.stat().st_size if audit_path.exists() else 0
    return stats


def _log_checks(
    checks: list[dict[str, Any]],
    proxy_config: Mapping[str, Any] | None,
    *,
    before: Mapping[str, int | None],
    after: Mapping[str, int | None],
) -> None:
    if not isinstance(proxy_config, Mapping):
        _add_check(checks, "logs.configured", None, "no config was loaded, so log paths could not be checked")
        return
    log_paths = {
        "record_out": Path(proxy_config["record_out"]) if proxy_config.get("record_out") else None,
        "audit_jsonl": _audit_event_sink_path(proxy_config),
    }
    for key, path in log_paths.items():
        if path is None:
            _add_check(checks, f"logs.{key}_configured", None, f"{key} is not configured")
            continue
        grew = (after.get(key) or 0) > (before.get(key) or 0)
        _add_check(
            checks,
            f"logs.{key}_grew",
            grew,
            f"{key} grew after doctor probes",
            details={"path": str(path), "before_bytes": before.get(key), "after_bytes": after.get(key)},
        )


def _audit_event_sink_path(proxy_config: Mapping[str, Any]) -> Path | None:
    event_sinks = proxy_config.get("event_sinks", [])
    if not isinstance(event_sinks, Sequence) or isinstance(event_sinks, str | bytes | bytearray):
        return None
    for sink in event_sinks:
        if isinstance(sink, Mapping) and sink.get("type") == "audit_jsonl" and sink.get("path"):
            return Path(str(sink["path"]))
    return None


def _summary(checks: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    return {
        "passed": sum(1 for check in checks if check.get("status") == "pass"),
        "failed": sum(1 for check in checks if check.get("status") == "fail"),
        "warnings": sum(1 for check in checks if check.get("status") == "warn"),
        "skipped": sum(1 for check in checks if check.get("status") == "skip"),
    }


def _recommendations(
    checks: Sequence[Mapping[str, Any]],
    *,
    headers: Mapping[str, str],
    public_url: str | None,
) -> list[str]:
    check_statuses = {str(check.get("id")): str(check.get("status")) for check in checks}
    recommendations: list[str] = []
    if public_url is None:
        recommendations.append("Pass --url with the public tunnel URL before sharing the MCP endpoint externally.")
    if not headers:
        recommendations.append("Pass --token or --header so doctor can verify authenticated MCP traffic.")
    if check_statuses.get("public.reachable") == "fail":
        recommendations.append(
            "Fix the public tunnel URL or provider connection first; "
            "the public endpoint did not complete an HTTP/TLS probe."
        )
    if check_statuses.get("public.unauthenticated_blocked") == "fail":
        recommendations.append("Point the tunnel at snulbug, not the upstream MCP server, and require bearer auth.")
    if any(check.get("status") == "fail" and str(check.get("id", "")).startswith("logs.") for check in checks):
        recommendations.append(
            "Run the proxy with record_out and an audit_jsonl event sink before relying on tunnel traffic."
        )
    if any(check.get("status") == "fail" and str(check.get("id", "")).startswith("config.") for check in checks):
        recommendations.append(
            "Regenerate with `snulbug mcp share quickstart --preset tunnel-safe` or restore safe defaults."
        )
    return recommendations


def _add_check(
    checks: list[dict[str, Any]],
    check_id: str,
    ok: bool | None,
    message: str,
    *,
    severity: str = "error",
    details: Mapping[str, Any] | None = None,
) -> None:
    if ok is True:
        status = "pass"
    elif ok is None:
        status = "skip"
    elif severity == "warning":
        status = "warn"
    else:
        status = "fail"
    checks.append(
        {
            "id": check_id,
            "status": status,
            "ok": ok,
            "severity": severity,
            "message": message,
            "details": dict(details or {}),
        }
    )
