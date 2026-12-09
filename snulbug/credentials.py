from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

CREDENTIAL_SCHEMES = {"bearer", "basic", "raw"}
CREDENTIAL_SOURCES: set[str] = set()
MAX_CREDENTIAL_BYTES = 16_384

_CREDENTIAL_ERRORS = {
    "credential.missing": "credential source is missing",
    "credential.unreadable": "credential source cannot be read",
    "credential.not_regular_file": "credential source must be a regular file",
    "credential.not_private": "credential file must not grant access to group or other users",
    "credential.too_large": "credential exceeds the 16384-byte limit",
    "credential.empty": "credential value is empty",
    "credential.invalid_encoding": "credential file must contain UTF-8 text",
    "credential.invalid_value": "credential must be a single HTTP header value without control characters",
    "credential.resolution_failed": "credential broker could not resolve the source",
}


class CredentialResolutionError(RuntimeError):
    """Raised when a configured credential reference cannot be resolved."""

    def __init__(self, message: str, *, code: str = "credential.resolution_failed") -> None:
        super().__init__(message)
        self.code = code if code in _CREDENTIAL_ERRORS else "credential.resolution_failed"


def _credential_error(code: str) -> CredentialResolutionError:
    if not isinstance(code, str) or code not in _CREDENTIAL_ERRORS:
        code = "credential.resolution_failed"
    return CredentialResolutionError(_CREDENTIAL_ERRORS[code], code=code)


class CredentialBroker:
    """Extension point for resolving upstream credentials at request/probe time."""

    type = ""

    @property
    def normalized_type(self) -> str:
        return str(self.type).strip().lower()

    def normalize(
        self,
        credential_id: str,
        entry: Mapping[str, Any],
        *,
        base_dir: Path,
        field: str,
        resolve_relative_paths: bool = True,
    ) -> dict[str, Any]:
        scheme = entry.get("scheme", "bearer")
        if scheme not in CREDENTIAL_SCHEMES:
            raise ValueError(f"{field}.scheme must be 'bearer', 'basic', or 'raw'")
        header = entry.get("header", "Authorization")
        if not isinstance(header, str) or not _valid_header_name(header):
            raise ValueError(f"{field}.header must be a valid HTTP header name")

        normalized: dict[str, Any] = {
            "id": credential_id,
            "type": self.normalized_type,
            "scheme": scheme,
            "header": header,
        }
        normalized.update(
            self.normalize_source(
                entry,
                base_dir=base_dir,
                field=field,
                resolve_relative_paths=resolve_relative_paths,
            )
        )
        return normalized

    def normalize_source(
        self,
        entry: Mapping[str, Any],
        *,
        base_dir: Path,
        field: str,
        resolve_relative_paths: bool,
    ) -> Mapping[str, Any]:
        raise NotImplementedError(f"credential broker {self.type!r} must implement normalize_source()")

    def resolve(self, credential: Mapping[str, Any]) -> str:
        raise NotImplementedError(f"credential broker {self.type!r} must implement resolve()")

    def metadata(self, credential: Mapping[str, Any]) -> Mapping[str, Any]:
        return {}


class EnvCredentialBroker(CredentialBroker):
    type = "env"

    def normalize_source(
        self,
        entry: Mapping[str, Any],
        *,
        base_dir: Path,
        field: str,
        resolve_relative_paths: bool,
    ) -> Mapping[str, Any]:
        del base_dir, resolve_relative_paths
        env_name = entry.get("env")
        if not isinstance(env_name, str) or not env_name:
            raise ValueError(f"{field}.env must be a non-empty environment variable name")
        return {"env": env_name}

    def resolve(self, credential: Mapping[str, Any]) -> str:
        env_name = str(credential.get("env") or "")
        value = os.environ.get(env_name)
        if value is None:
            raise _credential_error("credential.missing")
        return value

    def metadata(self, credential: Mapping[str, Any]) -> Mapping[str, Any]:
        return {"env": credential.get("env")}


class FileCredentialBroker(CredentialBroker):
    type = "file"

    def normalize_source(
        self,
        entry: Mapping[str, Any],
        *,
        base_dir: Path,
        field: str,
        resolve_relative_paths: bool,
    ) -> Mapping[str, Any]:
        path = entry.get("path")
        if not isinstance(path, str | Path) or not str(path):
            raise ValueError(f"{field}.path must be a non-empty file path")
        credential_path = Path(path)
        if resolve_relative_paths and not credential_path.is_absolute():
            credential_path = base_dir / credential_path
        return {"path": str(credential_path)}

    def resolve(self, credential: Mapping[str, Any], *, require_private: bool = False) -> str:
        path = Path(str(credential.get("path") or ""))
        try:
            # Nonblocking open prevents FIFOs from hanging a worker. Inspect the
            # opened descriptor so atomic replacement cannot change what is read.
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise _credential_error("credential.not_regular_file")
                if require_private and os.name == "posix" and info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                    raise _credential_error("credential.not_private")
                if info.st_size > MAX_CREDENTIAL_BYTES:
                    raise _credential_error("credential.too_large")
                raw = source.read(MAX_CREDENTIAL_BYTES + 1)
            if len(raw) > MAX_CREDENTIAL_BYTES:
                raise _credential_error("credential.too_large")
            return raw.decode("utf-8").strip()
        except FileNotFoundError:
            raise _credential_error("credential.missing") from None
        except IsADirectoryError:
            raise _credential_error("credential.not_regular_file") from None
        except OSError:
            raise _credential_error("credential.unreadable") from None
        except UnicodeError:
            raise _credential_error("credential.invalid_encoding") from None

    def metadata(self, credential: Mapping[str, Any]) -> Mapping[str, Any]:
        return {"path": credential.get("path")}


_CREDENTIAL_BROKER_REGISTRY: dict[str, CredentialBroker] = {}


def register_credential_broker(broker: CredentialBroker, *, replace: bool = False) -> CredentialBroker:
    """Register an upstream credential broker plugin."""

    broker_type = broker.normalized_type
    if not broker_type:
        raise ValueError("credential broker type is required")
    if broker_type in _CREDENTIAL_BROKER_REGISTRY and not replace:
        raise ValueError(f"credential broker already registered: {broker_type}")
    _CREDENTIAL_BROKER_REGISTRY[broker_type] = broker
    CREDENTIAL_SOURCES.clear()
    CREDENTIAL_SOURCES.update(_CREDENTIAL_BROKER_REGISTRY)
    return broker


def get_credential_broker(source_type: str) -> CredentialBroker:
    """Return a registered upstream credential broker."""

    broker_type = str(source_type).strip().lower()
    try:
        return _CREDENTIAL_BROKER_REGISTRY[broker_type]
    except KeyError as exc:
        known = ", ".join(list_credential_brokers()) or "<none>"
        raise ValueError(f"unknown credential broker {source_type!r}; known brokers: {known}") from exc


def list_credential_brokers() -> tuple[str, ...]:
    """Return registered credential broker types in registration order."""

    return tuple(_CREDENTIAL_BROKER_REGISTRY)


def normalize_fabric_credentials(
    value: Any,
    *,
    base_dir: str | Path = ".",
) -> dict[str, dict[str, Any]]:
    """Normalize [mcp.fabric.credentials] without reading secret values."""

    if value in (None, ""):
        return {}
    if not isinstance(value, Mapping):
        raise ValueError("mcp.fabric.credentials must be a table")

    base = Path(base_dir)
    credentials: dict[str, dict[str, Any]] = {}
    for credential_id, entry in value.items():
        if not isinstance(credential_id, str) or not credential_id.strip():
            raise ValueError("mcp.fabric.credentials keys must be non-empty strings")
        field = f"mcp.fabric.credentials.{credential_id}"
        if not isinstance(entry, Mapping):
            raise ValueError(f"{field} must be a table")
        credentials[credential_id] = _normalize_credential_entry(
            credential_id,
            entry,
            base_dir=base,
            field=field,
        )
    return credentials


def attach_upstream_credentials(
    proxy: Mapping[str, Any],
    credentials: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Attach resolved credential reference metadata to proxy upstream tables."""

    attached = dict(proxy)
    proxy_credential_ref = attached.get("upstream_credential")
    if isinstance(proxy_credential_ref, str):
        credential = credentials.get(proxy_credential_ref)
        if credential is None:
            raise ValueError(
                "mcp.proxy.upstream_credential references unknown "
                f"mcp.fabric.credentials entry: {proxy_credential_ref!r}"
            )
        attached["upstream_credential"] = dict(credential)

    upstreams = proxy.get("upstreams")
    if not isinstance(upstreams, list) or not upstreams:
        return attached

    normalized_upstreams = []
    for index, upstream in enumerate(upstreams):
        if not isinstance(upstream, Mapping):
            normalized_upstreams.append(upstream)
            continue
        item = dict(upstream)
        auth_ref = item.get("auth")
        credential_ref = item.get("credential")
        if auth_ref is None and isinstance(credential_ref, str):
            auth_ref = credential_ref
        if auth_ref is not None:
            if not isinstance(auth_ref, str) or not auth_ref:
                raise ValueError(f"mcp.proxy.upstreams[{index}].auth must be a non-empty credential id")
            credential = credentials.get(auth_ref)
            if credential is None:
                raise ValueError(
                    f"mcp.proxy.upstreams[{index}].auth references unknown mcp.fabric.credentials entry: {auth_ref!r}"
                )
            item["auth"] = auth_ref
            item["credential"] = dict(credential)
        normalized_upstreams.append(item)
    attached["upstreams"] = normalized_upstreams
    return attached


def normalize_upstream_credential(
    value: Any,
    *,
    field: str = "credential",
    base_dir: str | Path = ".",
    resolve_relative_paths: bool = False,
) -> dict[str, Any]:
    """Validate an already-attached upstream credential mapping."""

    if not isinstance(value, Mapping):
        raise ValueError(f"{field} must be a credential table")
    credential_id = value.get("id")
    if not isinstance(credential_id, str) or not credential_id:
        raise ValueError(f"{field}.id must be a non-empty string")
    return _normalize_credential_entry(
        credential_id,
        value,
        base_dir=Path(base_dir),
        field=field,
        resolve_relative_paths=resolve_relative_paths,
    )


def credential_header(credential: Mapping[str, Any]) -> tuple[str, str]:
    """Resolve a credential reference into an HTTP header pair."""

    normalized = normalize_upstream_credential(credential)
    broker = get_credential_broker(str(normalized["type"]))
    try:
        value = broker.resolve(normalized)
    except CredentialResolutionError as exc:
        raise _credential_error(getattr(exc, "code", "credential.resolution_failed")) from None
    except Exception:
        # Plugins may include tokens or provider response bodies in exceptions.
        raise _credential_error("credential.resolution_failed") from None
    if not isinstance(value, str):
        raise _credential_error("credential.invalid_value")
    if len(value) > MAX_CREDENTIAL_BYTES or len(value.encode("utf-8", errors="surrogatepass")) > MAX_CREDENTIAL_BYTES:
        raise _credential_error("credential.too_large")
    if not value.strip():
        raise _credential_error("credential.empty")
    if any(ord(char) < 32 or ord(char) == 127 or ord(char) > 255 for char in value):
        raise _credential_error("credential.invalid_value")
    return normalized["header"], _format_secret(value, scheme=normalized["scheme"])


def apply_credential_header(
    headers: Mapping[str, str],
    credential: Mapping[str, Any] | None,
) -> dict[str, str]:
    """Return headers with the upstream credential header injected."""

    outgoing = dict(headers)
    if not credential:
        return outgoing
    header_name, header_value = credential_header(credential)
    lower_name = header_name.lower()
    outgoing = {name: value for name, value in outgoing.items() if name.lower() != lower_name}
    outgoing[header_name] = header_value
    return outgoing


def credential_metadata(credential: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return audit/status-safe metadata without secret values."""

    if not credential:
        return {}
    normalized = normalize_upstream_credential(credential)
    broker = get_credential_broker(str(normalized["type"]))
    return _drop_empty(
        {
            "id": normalized.get("id"),
            "type": normalized.get("type"),
            "source": normalized.get("type"),
            "scheme": normalized.get("scheme"),
            "header": normalized.get("header"),
            **dict(broker.metadata(normalized)),
        }
    )


def credential_status(credential: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return safe availability status for a configured credential."""

    metadata = credential_metadata(credential)
    if not metadata:
        return {}
    try:
        credential_header(credential or {})
    except CredentialResolutionError as exc:
        return {**metadata, "configured": True, "available": False, "error": str(exc), "reason_code": exc.code}
    return {**metadata, "configured": True, "available": True}


def _normalize_credential_entry(
    credential_id: str,
    entry: Mapping[str, Any],
    *,
    base_dir: Path,
    field: str,
    resolve_relative_paths: bool = True,
) -> dict[str, Any]:
    source_type = entry.get("type", entry.get("source"))
    if source_type is None:
        if entry.get("env") is not None:
            source_type = "env"
        elif entry.get("path") is not None:
            source_type = "file"
    if source_type is None:
        known = ", ".join(list_credential_brokers()) or "<none>"
        raise ValueError(f"{field}.type must be one of: {known}")
    broker = get_credential_broker(str(source_type))
    return broker.normalize(
        credential_id,
        entry,
        base_dir=base_dir,
        field=field,
        resolve_relative_paths=resolve_relative_paths,
    )


def _format_secret(value: str, *, scheme: str) -> str:
    stripped = value.strip()
    if scheme == "raw":
        return stripped
    prefix = "Bearer" if scheme == "bearer" else "Basic"
    if stripped.lower().startswith(f"{prefix.lower()} "):
        return stripped
    return f"{prefix} {stripped}"


def _valid_header_name(value: str) -> bool:
    if not value:
        return False
    return all(33 <= ord(char) <= 126 and char != ":" for char in value)


def _drop_empty(value: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key): item for key, item in value.items() if item not in (None, "", [], {})}


for _broker in (EnvCredentialBroker(), FileCredentialBroker()):
    register_credential_broker(_broker, replace=True)
