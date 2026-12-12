from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from importlib.resources import files
from pathlib import Path
from time import perf_counter
from typing import Any


class LuaRuntimeError(RuntimeError):
    """Raised when the Lua engine cannot load or execute a script."""


class LuaDecisionError(ValueError):
    """Raised when a script returns an invalid middleware decision."""


LuaValue = str | int | float | bool | None | list["LuaValue"] | dict[str, "LuaValue"]


def lua_literal(value: str | int | float | bool) -> str:
    """Lua strings use UTF-8 and decimal byte escapes, not JSON unicode escapes."""
    if not isinstance(value, str):
        return json.dumps(value, allow_nan=False)
    return (
        '"'
        + "".join(
            f"\\{ord(char):03d}" if ord(char) < 32 else "\\" + char if char in {'"', "\\"} else char for char in value
        )
        + '"'
    )


def _invalid_constant(value: str) -> None:
    raise ValueError(f"invalid JSON number: {value}")


def parse_policy_body(body: bytes | str, scope: dict[str, Any] | None = None) -> Any:
    """Cache only within the ASGI request; a body rewrite invalidates the parsed value."""
    cache_key = "snulbug.parsed_body"
    if scope is not None:
        cached = scope.get(cache_key)
        if cached is not None and cached[0] == body:
            return cached[1]
    try:
        source = body.decode("utf-8") if isinstance(body, bytes) else body
        value = json.loads(source, parse_constant=_invalid_constant) if source else None
    except (ValueError, RecursionError):
        value = None
    if scope is not None:
        scope[cache_key] = (body, value)
    return value


@dataclass(frozen=True)
class PolicyInput:
    request: Mapping[str, Any]
    context: Mapping[str, Any]
    body: Any

    @classmethod
    def from_request(cls, request: Mapping[str, Any], context: Mapping[str, Any] | None = None) -> PolicyInput:
        body = request.get("body")
        return cls(request, context or {}, parse_policy_body(body) if isinstance(body, (str, bytes)) else None)


@dataclass(frozen=True)
class LuaDecisionTrace:
    """Execution trace for one Lua policy decision."""

    decision: dict[str, Any]
    source_name: str
    duration_ms: float
    instruction_count: int
    state_operations: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_name": self.source_name,
            "duration_ms": self.duration_ms,
            "instruction_count": self.instruction_count,
            "state_operations": self.state_operations,
        }


@dataclass(frozen=True)
class CompiledLuaScript:
    """A compiled Lua policy script."""

    source_name: str
    _runtime: Any = field(repr=False)
    _handler: Any = field(repr=False)
    _mark_array: Any = field(repr=False)
    _null: Any = field(repr=False)
    _json_kind: Any = field(repr=False)
    capabilities: list[dict[str, Any]] = field(default_factory=list)

    def decide(self, request: Mapping[str, Any], context: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return self.decide_with_trace(request, context).decision

    def decide_with_trace(
        self,
        request: Mapping[str, Any],
        context: Mapping[str, Any] | None = None,
        state: Any = None,
    ) -> LuaDecisionTrace:
        return self.evaluate(PolicyInput.from_request(request, context), state)

    def _json_value(self, value: Any) -> Any:
        if value is None:
            return self._null
        if isinstance(value, dict):
            return self._runtime.table_from({k: self._json_value(v) for k, v in value.items()})
        if isinstance(value, list):
            return self._mark_array(self._runtime.table_from([self._json_value(v) for v in value]))
        return value

    def evaluate(self, inputs: PolicyInput, state: Any = None) -> LuaDecisionTrace:
        started_at = perf_counter()
        try:
            body = self._json_value(inputs.body) if isinstance(inputs.body, (dict, list)) else None
            result = self._handler(
                _to_lua(self._runtime, inputs.request),
                _to_lua(self._runtime, inputs.context),
                _to_lua(self._runtime, _state_api(state)),
                body,
            )
        except LuaDecisionError:
            raise
        except Exception as exc:  # Lupa raises LuaError, but do not import it at module import time.
            raise LuaRuntimeError(f"Lua script {self.source_name!r} failed: {exc}") from exc
        duration_ms = (perf_counter() - started_at) * 1000

        execution = _from_lua(result, self._json_kind)
        if not isinstance(execution, dict):
            raise LuaDecisionError("Lua runtime returned an invalid execution result")

        decision = _normalize_decision(execution.get("decision"))
        instruction_count = execution.get("instruction_count", 0)
        if not isinstance(instruction_count, int):
            raise LuaDecisionError("Lua runtime returned an invalid instruction count")

        return LuaDecisionTrace(
            decision=decision,
            source_name=self.source_name,
            duration_ms=duration_ms,
            instruction_count=instruction_count,
            state_operations=[dict(operation) for operation in getattr(state, "operations", [])],
        )


_ACTIONS = ("continue", "set_context", "rewrite", "respond", "reject", "challenge", "redirect", "rate_limit", "confirm")


def _validate_rewrite(decision: Mapping[str, Any]) -> None:
    path = decision.get("path")
    if path is not None and (not isinstance(path, str) or not path.startswith("/")):
        raise LuaDecisionError("Lua rewrite field 'path' must be an absolute path string")
    if "query" in decision and "query_string" in decision:
        raise LuaDecisionError("Lua rewrite may set either 'query' or 'query_string', not both")
    if "query" in decision and not isinstance(decision["query"], Mapping):
        raise LuaDecisionError("Lua rewrite field 'query' must be a table/object")
    query_string = decision.get("query_string")
    if query_string is not None and (not isinstance(query_string, str) or not query_string.isascii()):
        raise LuaDecisionError("Lua rewrite field 'query_string' must be an ASCII string")
    if "body_base64" in decision:
        if "body" in decision:
            raise LuaDecisionError("Lua rewrite may set either 'body' or 'body_base64', not both")
        try:
            base64.b64decode(decision["body_base64"], validate=True)
        except (TypeError, ValueError) as exc:
            raise LuaDecisionError("Lua rewrite field 'body_base64' must be valid base64") from exc


def _normalize_decision(decision: Any) -> dict[str, Any]:
    if decision is None:
        decision = {"action": "continue"}
    if isinstance(decision, str):
        decision = {"action": decision}
    if not isinstance(decision, dict):
        raise LuaDecisionError("Lua script must return a table, action string, or nil")

    action = decision.get("action", "continue")
    if not isinstance(action, str):
        raise LuaDecisionError("Lua decision field 'action' must be a string")
    if action not in _ACTIONS:
        raise LuaDecisionError(f"Lua action must be one of {', '.join(_ACTIONS)}; got {action!r}")
    decision["action"] = action
    for field_name in ("context", "headers"):
        if field_name in decision and not isinstance(decision[field_name], Mapping):
            raise LuaDecisionError(f"Lua decision field {field_name!r} must be a table/object")
    if "status" in decision and (type(decision["status"]) is not int or not 100 <= decision["status"] <= 599):
        raise LuaDecisionError("Lua decision field 'status' must be an HTTP status integer")
    if action == "rewrite":
        _validate_rewrite(decision)
    elif action == "redirect":
        location = decision.get("location")
        if not isinstance(location, str) or not location:
            raise LuaDecisionError("Lua redirect action requires non-empty field 'location'")
        if decision.get("status", 307) not in {301, 302, 303, 307, 308}:
            raise LuaDecisionError("Lua redirect field 'status' must be one of 301, 302, 303, 307, 308")
    elif action == "rate_limit":
        if type(decision.get("key")) not in (str, int) or decision["key"] == "":
            raise LuaDecisionError("Lua rate_limit action requires field 'key' (non-empty string or integer)")
        for field_name in ("limit", "window"):
            if type(decision.get(field_name)) is not int or decision[field_name] <= 0:
                raise LuaDecisionError(f"Lua rate_limit field {field_name!r} must be positive integer")
        # Policies may partition by bearer credential. Neither evidence nor state
        # should retain the raw key, including for previously generated bundles.
        decision["key"] = "sha256:" + hashlib.sha256(str(decision["key"]).encode()).hexdigest()
    for metadata_field in ("reason", "reason_code"):
        if metadata_field in decision and not isinstance(decision[metadata_field], str):
            raise LuaDecisionError(f"Lua decision field {metadata_field!r} must be a string")
    return decision


def compile_lua_script(
    source: str,
    *,
    source_name: str = "<snulbug>",
    instruction_limit: int = 100_000,
    memory_limit_bytes: int | None = 8 * 1024 * 1024,
) -> CompiledLuaScript:
    """Compile a Lua policy script in a narrow sandbox.

    Scripts must return a function with this shape:

        return function(request, context, state)
          return { action = "continue" }
        end

    The script sees only safe standard-library globals and the request/context
    tables passed to the returned function. When configured, the state argument
    contains a narrow capability table. Python objects are recursively converted
    to Lua tables before execution.
    """

    try:
        from lupa import LuaRuntime  # type: ignore[import-not-found]
    except Exception as exc:  # pragma: no cover - exercised only without the optional runtime installed.
        raise LuaRuntimeError(
            "snulbug requires the 'lupa' package to execute Lua scripts. "
            "Install this project with its runtime dependencies."
        ) from exc

    runtime_kwargs: dict[str, Any] = {
        "unpack_returned_tuples": True,
        "register_eval": False,
        "register_builtins": False,
    }
    if memory_limit_bytes is not None:
        runtime_kwargs["max_memory"] = memory_limit_bytes

    try:
        runtime = LuaRuntime(**runtime_kwargs)
    except TypeError:
        runtime_kwargs.pop("max_memory", None)
        runtime = LuaRuntime(**runtime_kwargs)
        if memory_limit_bytes is not None and hasattr(runtime, "set_max_memory"):
            runtime.set_max_memory(memory_limit_bytes)

    loader = runtime.execute(_loader_source())
    try:
        loaded = loader(source, source_name, int(instruction_limit))
    except Exception as exc:
        raise LuaRuntimeError(f"Could not compile Lua script {source_name!r}: {exc}") from exc

    handler, declarations, mark_array, null, json_kind = loaded
    capabilities = _normalize_capability_declarations(_from_lua(declarations))

    return CompiledLuaScript(
        source_name=source_name,
        capabilities=capabilities,
        _runtime=runtime,
        _handler=handler,
        _mark_array=mark_array,
        _null=null,
        _json_kind=json_kind,
    )


def compile_lua_file(
    path: str | Path,
    *,
    instruction_limit: int = 100_000,
    memory_limit_bytes: int | None = 8 * 1024 * 1024,
) -> CompiledLuaScript:
    lua_path = Path(path)
    return compile_lua_script(
        lua_path.read_text(encoding="utf-8"),
        source_name=str(lua_path),
        instruction_limit=instruction_limit,
        memory_limit_bytes=memory_limit_bytes,
    )


def _to_lua(runtime: Any, value: Any) -> Any:
    if isinstance(value, Mapping):
        return runtime.table_from({str(k): _to_lua(runtime, v) for k, v in value.items()})
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return runtime.table_from([_to_lua(runtime, item) for item in value])
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return value


def _state_api(state: Any) -> Any:
    if state is None:
        return None
    if hasattr(state, "lua_api"):
        return state.lua_api()
    return state


def _from_lua(value: Any, json_kind: Any = None) -> Any:
    if _is_lua_table(value):
        keys = list(value.keys())
        if not keys and json_kind is not None:
            kind = json_kind(value)
            if kind == "null":
                return None
            if kind == "array":
                return []
        if keys and all(type(key) is int and 1 <= key <= len(keys) for key in keys):
            return [_from_lua(value[index], json_kind) for index in range(1, len(keys) + 1)]
        return {str(key): _from_lua(value[key], json_kind) for key in keys}
    return value


def _is_lua_table(value: Any) -> bool:
    return hasattr(value, "keys") and hasattr(value, "__getitem__") and not isinstance(value, dict)


def _normalize_capability_declarations(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    declared: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in value:
        if isinstance(item, str):
            raw = {"id": item}
        elif isinstance(item, Mapping):
            raw = item
        else:
            continue
        capability_id = str(raw.get("id") or "").strip()
        if not capability_id or capability_id in seen or not _valid_capability_id(capability_id):
            continue
        seen.add(capability_id)
        declared.append(
            {
                key: item
                for key, item in {
                    "id": capability_id,
                    "label": str(raw.get("label") or capability_id).strip(),
                    "description": str(raw.get("description") or "").strip(),
                    "default": raw.get("default") is True,
                }.items()
                if item not in ("", None, False)
            }
        )
    return declared


def _valid_capability_id(value: str) -> bool:
    return all(char.isalnum() or char in {"_", "-", ".", ":"} for char in value)


# These fragments share a lexical scope. Only safe_env is visible to policies.
_LUA_MODULES = ("core", "access", "auth", "routing", "mcp", "intent", "cap", "workspace", "runner")


@cache
def _loader_source() -> str:
    root = files("snulbug").joinpath("lua")
    parts = [root.joinpath(f"{name}.lua").read_text(encoding="utf-8") for name in _LUA_MODULES]
    return "return function(source, source_name, instruction_limit)\n" + "\n".join(parts) + "\nend"
