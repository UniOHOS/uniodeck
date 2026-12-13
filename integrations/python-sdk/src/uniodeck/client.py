"""HTTP control-plane client for the local UnioDeck daemon (uniodeckd /api/v1)."""

from __future__ import annotations

from .outcome import checked, diff_ok, run_ok

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence


class UnioDeckError(Exception):
    """Base exception for all UnioDeck SDK errors."""


class DaemonNotFoundError(UnioDeckError):
    """Raised when daemon.json cannot be located or parsed."""


class AssertionFailedError(UnioDeckError):
    """Raised when a strict regression assertion fails."""


class UnioDeckApiError(UnioDeckError):
    """Structured HTTP API error returned by uniodeckd."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        payload: Mapping[str, Any] | None = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.retryable = retryable
        self.payload: dict[str, Any] = dict(payload) if payload else {}
        super().__init__(f"HTTP {status_code} [{code}]: {message}")


class AuthenticationError(UnioDeckApiError):
    """HTTP 401 Unauthorized: invalid or missing Bearer token."""


class ForbiddenError(UnioDeckApiError):
    """HTTP 403 Forbidden: role mismatch or external lease denied."""


class LeaseHeldByOtherError(ForbiddenError):
    """HTTP 403 ERR_LEASE_HELD_BY_OTHER: external device lease belongs to another session."""


class LockedByLeaseGateError(UnioDeckApiError):
    """HTTP 423 Locked: mutation blocked by LeaseGate."""


class HumanTakeoverError(LockedByLeaseGateError):
    """HTTP 423 ERR_PAUSED_BY_HUMAN_TAKEOVER: human operator currently owns the device."""


class DrainingAtomicError(LockedByLeaseGateError):
    """HTTP 423 ERR_DRAINING_ATOMIC: LeaseGate is draining an active atomic operation."""


def resolve_state_dir(state_dir: str | Path | None = None) -> Path:
    """Resolve UNIODECK_STATE_DIR with standard XDG fallback."""
    if state_dir is not None:
        return Path(state_dir)
    env_dir = os.environ.get("UNIODECK_STATE_DIR")
    if env_dir:
        return Path(env_dir)
    return Path.home() / ".local" / "state" / "uniodeck"


def resolve_tmp_dir(
    tmp_dir: str | Path | None = None,
    *,
    state_dir: str | Path | None = None,
) -> Path:
    """Resolve UNIODECK_TMP_DIR on persistent disk (never /tmp or /dev/shm)."""
    if tmp_dir is not None:
        return Path(tmp_dir)
    env_tmp = os.environ.get("UNIODECK_TMP_DIR")
    if env_tmp:
        return Path(env_tmp)
    return resolve_state_dir(state_dir) / "tmp"


def validate_loopback_bind_addr(bind_addr: str) -> str:
    """Validate that daemon.json bind_addr points strictly to a loopback host:port."""
    if not isinstance(bind_addr, str) or not bind_addr.strip():
        raise ValueError("daemon.json bind_addr must be a non-empty loopback host:port")
    raw = bind_addr.strip()
    candidate = raw if raw.startswith(("http://", "https://")) else f"http://{raw}"
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported scheme in bind_addr {bind_addr!r}")
    if parsed.username or parsed.password:
        raise ValueError(f"Credentials are not allowed in bind_addr {bind_addr!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(f"Path, query, or fragment not allowed in bind_addr {bind_addr!r}")

    hostname = (parsed.hostname or "").lower()
    is_loopback = hostname == "localhost"
    if not is_loopback and hostname:
        try:
            is_loopback = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback:
        raise ValueError(f"bind_addr {bind_addr!r} must point to a loopback address")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in bind_addr {bind_addr!r}") from exc
    if port is None or port < 1 or port > 65535:
        raise ValueError(f"bind_addr {bind_addr!r} must specify an explicit port in 1..65535")

    return raw


@dataclass(frozen=True, repr=False)
class DaemonConfig:
    """Runtime metadata loaded from $UNIODECK_STATE_DIR/daemon.json."""

    pid: int
    bind_addr: str
    human_token: str
    agent_token: str
    started_at_ms: int
    version: str
    state_dir: Path | None = None

    def __post_init__(self) -> None:
        validate_loopback_bind_addr(self.bind_addr)

    def __repr__(self) -> str:
        return (
            f"DaemonConfig(pid={self.pid!r}, bind_addr={self.bind_addr!r}, "
            f"human_token='[REDACTED]', agent_token='[REDACTED]', "
            f"started_at_ms={self.started_at_ms!r}, version={self.version!r}, "
            f"state_dir={self.state_dir!r})"
        )

    @property
    def base_url(self) -> str:
        if self.bind_addr.startswith(("http://", "https://")):
            return self.bind_addr.rstrip("/")
        return f"http://{self.bind_addr.rstrip('/')}"

    @classmethod
    def from_state_dir(cls, state_dir: str | Path | None = None) -> DaemonConfig:
        resolved = resolve_state_dir(state_dir)
        daemon_json = resolved / "daemon.json"
        if not daemon_json.is_file():
            raise DaemonNotFoundError(f"daemon.json not found at {daemon_json}")
        try:
            raw = json.loads(daemon_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DaemonNotFoundError(f"Failed to read {daemon_json}: {exc}") from exc

        required = ("pid", "bind_addr", "human_token", "agent_token", "started_at_ms", "version")
        missing = [field for field in required if field not in raw]
        if missing:
            raise DaemonNotFoundError(
                f"Malformed daemon.json at {daemon_json}: missing fields {missing}"
            )

        try:
            return cls(
                pid=int(raw["pid"]),
                bind_addr=str(raw["bind_addr"]),
                human_token=str(raw["human_token"]),
                agent_token=str(raw["agent_token"]),
                started_at_ms=int(raw["started_at_ms"]),
                version=str(raw["version"]),
                state_dir=resolved,
            )
        except ValueError as exc:
            raise DaemonNotFoundError(f"Invalid daemon.json at {daemon_json}: {exc}") from exc


def _classify_api_error(
    status_code: int,
    payload: Mapping[str, Any] | None,
    raw_text: str,
) -> UnioDeckApiError:
    data = dict(payload) if payload else {}
    code = str(data.get("code") or f"HTTP_{status_code}")
    message = str(data.get("message") or raw_text or f"Daemon returned HTTP {status_code}")
    retryable = bool(data.get("retryable", status_code in (423, 429, 503)))

    if status_code == 401:
        return AuthenticationError(status_code, code, message, retryable=False, payload=data)
    if status_code == 403:
        if code == "ERR_LEASE_HELD_BY_OTHER":
            return LeaseHeldByOtherError(status_code, code, message, retryable=retryable, payload=data)
        return ForbiddenError(status_code, code, message, retryable=retryable, payload=data)
    if status_code == 423:
        if code == "ERR_PAUSED_BY_HUMAN_TAKEOVER":
            return HumanTakeoverError(status_code, code, message, retryable=True, payload=data)
        if code == "ERR_DRAINING_ATOMIC":
            return DrainingAtomicError(status_code, code, message, retryable=True, payload=data)
        return LockedByLeaseGateError(status_code, code, message, retryable=retryable, payload=data)
    return UnioDeckApiError(status_code, code, message, retryable=retryable, payload=data)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The local daemon must not redirect a targeted request or its credentials."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class UnioDeckClient:
    """Synchronous zero-extra-dependency HTTP client for uniodeckd /api/v1/*."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        role: Literal["agent", "human"] = "agent",
        caller_session_id: str | None = None,
        human_token: str | None = None,
        agent_token: str | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.role: Literal["agent", "human"] = role
        if role == "agent":
            # Strictly forbid retaining or falling back to human_token on agent clients.
            self.human_token: str | None = None
            self.agent_token: str | None = agent_token
            if token is not None:
                self.token = token
            else:
                self.token = agent_token or ""
        else:
            self.human_token = human_token
            self.agent_token = agent_token
            if token is not None:
                self.token = token
            else:
                self.token = human_token or ""
        self.caller_session_id = caller_session_id or f"py-sdk-{os.getpid()}"
        self.timeout_s = timeout_s
        # Bypass any environment HTTP_PROXY for loopback daemon connections.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def __repr__(self) -> str:
        return (
            f"UnioDeckClient(base_url={self.base_url!r}, role={self.role!r}, "
            f"caller_session_id={self.caller_session_id!r}, token='[REDACTED]')"
        )

    @classmethod
    def from_daemon_json(
        cls,
        state_dir: str | Path | None = None,
        *,
        role: Literal["agent", "human"] = "agent",
        caller_session_id: str | None = None,
        timeout_s: float = 30.0,
    ) -> UnioDeckClient:
        cfg = DaemonConfig.from_state_dir(state_dir)
        if role == "human":
            return cls(
                base_url=cfg.base_url,
                token=cfg.human_token,
                role="human",
                caller_session_id=caller_session_id,
                human_token=cfg.human_token,
                agent_token=None,
                timeout_s=timeout_s,
            )
        return cls(
            base_url=cfg.base_url,
            token=cfg.agent_token,
            role="agent",
            caller_session_id=caller_session_id,
            human_token=None,
            agent_token=cfg.agent_token,
            timeout_s=timeout_s,
        )

    def _encode_id(self, device_id: str) -> str:
        return urllib.parse.quote(device_id, safe="")

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        auth: bool = True,
        require_caller_header: bool = False,
        snapshot_caller: str | None = None,
        token_override: str | None = None,
        timeout_s: float | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        if params:
            query_items: list[tuple[str, str]] = []
            for key, value in params.items():
                if value is None:
                    continue
                if isinstance(value, (list, tuple)):
                    query_items.append((key, ",".join(str(item) for item in value)))
                elif isinstance(value, bool):
                    query_items.append((key, "true" if value else "false"))
                else:
                    query_items.append((key, str(value)))
            if query_items:
                url = f"{url}?{urllib.parse.urlencode(query_items)}"

        headers: dict[str, str] = {"Accept": "application/json"}
        if auth:
            active_token = token_override if token_override is not None else self.token
            if active_token:
                headers["Authorization"] = f"Bearer {active_token}"
        if snapshot_caller is not None:
            headers["X-UnioDeck-Caller"] = snapshot_caller
        elif require_caller_header or self.caller_session_id:
            if self.caller_session_id:
                headers["X-UnioDeck-Caller"] = self.caller_session_id

        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url=url, data=data, headers=headers, method=method.upper())
        effective_timeout = self.timeout_s if timeout_s is None else timeout_s

        try:
            with self._opener.open(req, timeout=effective_timeout) as resp:
                raw = resp.read().decode("utf-8")
                if not raw.strip():
                    return {}
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            raw_text = ""
            parsed: Mapping[str, Any] | None = None
            try:
                raw_text = exc.read().decode("utf-8", errors="replace")
                if raw_text.strip():
                    candidate = json.loads(raw_text)
                    if isinstance(candidate, Mapping):
                        parsed = candidate
            except Exception:
                parsed = None
            raise _classify_api_error(exc.code, parsed, raw_text) from exc
        except urllib.error.URLError as exc:
            raise UnioDeckError(f"Failed to connect to uniodeckd at {url}: {exc.reason}") from exc

    # --- Liveness & Device Discovery ---

    def health(self) -> dict[str, Any]:
        """GET /api/v1/health (unauthenticated loopback liveness)."""
        return dict(self._request("GET", "/api/v1/health", auth=False))

    def list_devices(self) -> list[dict[str, Any]]:
        """GET /api/v1/devices."""
        resp = self._request("GET", "/api/v1/devices")
        if isinstance(resp, list):
            return list(resp)
        if isinstance(resp, Mapping) and isinstance(resp.get("devices"), list):
            return list(resp["devices"])
        return []

    def _status_snapshot(self, device_id: str, *, takeover: bool) -> dict[str, Any]:
        caller = self.caller_session_id
        if (not isinstance(device_id, str) or device_id != device_id.strip()
                or "," in device_id or device_id in ("", ".", "..", "*") or not device_id.isprintable()
                or not isinstance(caller, str) or not caller.isascii() or not caller.isprintable()
                or " " in caller or "," in caller or caller.endswith(":")
                or caller in ("", "agent-readonly", "human-operator", "uniodeck-cli", "py-sdk-")
                or (caller.startswith("py-sdk-") and caller[7:].isdigit())):
            raise ValueError("Expected a single device ID and explicit caller_session_id")
        endpoint = "takeover" if takeover else "status"
        payload = self._request("GET", f"/api/v1/devices/{self._encode_id(device_id)}/{endpoint}",
                                snapshot_caller=caller)

        gates = ("STANDALONE_IDLE", "AI_ACTIVE", "DRAINING_ATOMIC", "HUMAN_OWNED")
        states = ("UNKNOWN", "OFFLINE", "OFFLINE_CHARGING", "FASTBOOT_BOOTLOADER", "FASTBOOTD",
                  "STAGE1_ACM", "RECOVERY", "REBOOTING_WAIT", "HMOS_UNAUTHORIZED", "HMOS_DEPLOYING",
                  "HMOS_ONLINE", "HMOS_USB_ABSENT_WIFI_ONLY", "ERROR")

        def valid(v: Any) -> bool:
            if (not isinstance(v, dict) or v.get("device_id") != device_id or "devices" in v
                    or any(str(k).startswith("reported_") for k in v)
                    or v.get("ok", True) is not True or v.get("success", True) is not True
                    or v.get("truncated", False) is not False or v.get("error") is not None
                    or any(k in v and v[k] not in gates for k in ("gate_state", "lease_state"))):
                return False
            if takeover or "external_lease" in v:
                lease = v.get("external_lease")
                if (not isinstance(lease, dict) or lease.get("state") not in (
                        "unlocked", "held_by_self", "held_by_other", "parse_error_fail_closed",
                        "UNLOCKED", "UNCLAIMED", "HELD_BY_SELF", "HELD_BY_OTHER",
                        "PARSE_ERROR", "PARSE_ERROR_FAIL_CLOSED")
                        or any(lease.get(k) is not None and not isinstance(lease[k], str)
                               for k in ("holder_id", "device_serial", "source_path", "reason"))
                        or type(lease.get("observed_at_ms", 0)) is not int
                        or not 0 <= lease.get("observed_at_ms", 0) < 2**64):
                    return False
            return "gate_state" in v if takeover else "lease_state" in v and v.get("substate") in states

        if not valid(payload) or ("device" in payload and (
                takeover or not valid(payload["device"])
                or any(payload[k] != payload["device"][k] for k in ("substate", "lease_state")))):
            raise ValueError("Missing or inconsistent device snapshot")
        # Neither a successful GET nor a caller-supplied ID attests a physical refresh.
        if "device" in payload:
            payload = {**payload, "device": {**payload["device"], "live_read": False}}
        return {**payload, "live_read": False}

    def device_status(self, device_id: str) -> dict[str, Any]:
        """Get one snapshot using the explicit current caller. May be cached."""
        return self._status_snapshot(device_id, takeover=False)

    # --- Observation & Capture ---

    def capture(
        self,
        device_id: str,
        *,
        display_id: int = 0,
        include_ui_tree: bool = False,
    ) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/capture."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/devices/{self._encode_id(device_id)}/capture",
                json_body={"display_id": display_id, "include_ui_tree": include_ui_tree},
            )
        )

    def ui_tree(
        self,
        device_id: str,
        *,
        query: str | None = None,
        max_nodes: int | None = None,
    ) -> dict[str, Any]:
        """GET /api/v1/devices/{id}/ui-tree."""
        return dict(
            self._request(
                "GET",
                f"/api/v1/devices/{self._encode_id(device_id)}/ui-tree",
                params={"query": query, "max_nodes": max_nodes},
            )
        )

    def logs(
        self,
        device_id: str,
        *,
        sources: Sequence[str] | None = None,
        since_ms: int | None = None,
        until_ms: int | None = None,
        min_level: str | None = None,
        keyword: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """GET /api/v1/devices/{id}/logs."""
        return dict(
            self._request(
                "GET",
                f"/api/v1/devices/{self._encode_id(device_id)}/logs",
                params={
                    "sources": list(sources) if sources is not None else None,
                    "since_ms": since_ms,
                    "until_ms": until_ms,
                    "min_level": min_level,
                    "keyword": keyword,
                    "limit": limit,
                },
            )
        )

    def forensic_bundle(
        self,
        device_id: str,
        *,
        window_sec: int = 60,
        reason: str = "",
    ) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/forensic-bundle."""
        return dict(
            self._request(
                "POST",
                f"/api/v1/devices/{self._encode_id(device_id)}/forensic-bundle",
                json_body={"window_sec": int(window_sec), "reason": reason},
            )
        )

    # --- LeaseGate-Gated Device Mutations ---

    def ui_act(self, device_id: str, action: str, **params: Any) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/ui-act (LeaseGate-gated)."""
        body: dict[str, Any] = {"action": action}
        body.update({k: v for k, v in params.items() if v is not None})
        return dict(
            self._request(
                "POST",
                f"/api/v1/devices/{self._encode_id(device_id)}/ui-act",
                json_body=body,
                require_caller_header=True,
            )
        )

    def tap(self, device_id: str, x: int, y: int, *, display_id: int = 0) -> dict[str, Any]:
        return self.ui_act(device_id, "tap", x=int(x), y=int(y), display_id=int(display_id))

    def double_tap(self, device_id: str, x: int, y: int, *, display_id: int = 0) -> dict[str, Any]:
        return self.ui_act(device_id, "double_tap", x=int(x), y=int(y), display_id=int(display_id))

    def long_press(
        self,
        device_id: str,
        x: int,
        y: int,
        *,
        duration_ms: int = 600,
        display_id: int = 0,
    ) -> dict[str, Any]:
        return self.ui_act(
            device_id,
            "long_press",
            x=int(x),
            y=int(y),
            duration_ms=int(duration_ms),
            display_id=int(display_id),
        )

    def swipe(
        self,
        device_id: str,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        *,
        duration_ms: int = 300,
        display_id: int = 0,
    ) -> dict[str, Any]:
        return self.ui_act(
            device_id,
            "swipe",
            x=int(x1),
            y=int(y1),
            x2=int(x2),
            y2=int(y2),
            duration_ms=int(duration_ms),
            display_id=int(display_id),
        )

    def key(self, device_id: str, keycode: int, *, modifiers: int = 0) -> dict[str, Any]:
        return self.ui_act(device_id, "key", keycode=int(keycode), modifiers=int(modifiers))

    def utf8_text(
        self,
        device_id: str,
        text: str,
        *,
        preserve_clipboard: bool = True,
    ) -> dict[str, Any]:
        return self.ui_act(
            device_id,
            "utf8_text",
            text=text,
            preserve_clipboard=bool(preserve_clipboard),
        )

    def clipboard_get(self, device_id: str) -> dict[str, Any]:
        return self.ui_act(device_id, "clipboard_get")

    def clipboard_set(self, device_id: str, text: str) -> dict[str, Any]:
        return self.ui_act(device_id, "clipboard_set", text=text)

    def wait_element(
        self,
        device_id: str,
        selector: str,
        *,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        return self.ui_act(
            device_id,
            "wait_element",
            selector=selector,
            timeout_ms=int(timeout_ms),
        )

    def shell(
        self,
        device_id: str,
        command: str,
        *,
        timeout_ms: int = 15000,
    ) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/shell (LeaseGate-gated)."""
        http_timeout = max(self.timeout_s, (timeout_ms / 1000.0) + 5.0)
        return dict(
            self._request(
                "POST",
                f"/api/v1/devices/{self._encode_id(device_id)}/shell",
                json_body={"command": command, "timeout_ms": int(timeout_ms)},
                require_caller_header=True,
                timeout_s=http_timeout,
            )
        )

    def lifecycle(self, device_id: str, op: str, **params: Any) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/lifecycle (atomic LeaseGate-gated)."""
        body: dict[str, Any] = {"op": op}
        body.update({k: v for k, v in params.items() if v is not None})
        timeout_ms = params.get("timeout_ms")
        http_timeout = self.timeout_s
        if isinstance(timeout_ms, (int, float)):
            http_timeout = max(self.timeout_s, (float(timeout_ms) / 1000.0) + 5.0)
        return dict(
            self._request(
                "POST",
                f"/api/v1/devices/{self._encode_id(device_id)}/lifecycle",
                json_body=body,
                require_caller_header=True,
                timeout_s=http_timeout,
            )
        )

    def wait_substate(
        self,
        device_id: str,
        target_substate: str,
        *,
        timeout_ms: int = 30000,
    ) -> dict[str, Any]:
        return self.lifecycle(
            device_id,
            "wait_substate",
            target_substate=target_substate,
            timeout_ms=int(timeout_ms),
        )

    # --- Human Takeover & LeaseGate Control ---

    def takeover(self, device_id: str, *, use_human_token: bool = False) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/takeover (human_token required by daemon)."""
        override = self.human_token if (use_human_token and self.role == "human") else None
        return dict(
            self._request(
                "POST",
                f"/api/v1/devices/{self._encode_id(device_id)}/takeover",
                json_body={},
                token_override=override,
            )
        )

    def handback(
        self,
        device_id: str,
        *,
        note: str = "",
        use_human_token: bool = False,
    ) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/handback (human_token required by daemon)."""
        override = self.human_token if (use_human_token and self.role == "human") else None
        return dict(
            self._request(
                "POST",
                f"/api/v1/devices/{self._encode_id(device_id)}/handback",
                json_body={"note": note},
                token_override=override,
            )
        )

    def force_unlock(
        self,
        device_id: str,
        *,
        reason: str = "operator force-unlock",
        use_human_token: bool = False,
    ) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/force-unlock (human_token required by daemon)."""
        override = self.human_token if (use_human_token and self.role == "human") else None
        return dict(
            self._request(
                "POST",
                f"/api/v1/devices/{self._encode_id(device_id)}/force-unlock",
                json_body={"reason": reason},
                token_override=override,
            )
        )

    def takeover_status(self, device_id: str) -> dict[str, Any]:
        """GET /api/v1/devices/{id}/takeover."""
        return self._status_snapshot(device_id, takeover=True)

    # --- Regression, Baselines & HIL ---

    def run_regression(
        self,
        device_id: str,
        *,
        suite_path: str | None = None,
        suite_yaml: str | None = None,
        build_tag: str = "",
        **extra: Any,
    ) -> dict[str, Any]:
        """POST /api/v1/devices/{id}/regression."""
        # Match Rust str::trim (Unicode White_Space), not Python's extra C0 separators.
        whitespace = "\t\n\v\f\r \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000"
        whitespace += "".join(map(chr, range(0x2000, 0x200B)))
        build_tag = build_tag.strip(whitespace) if isinstance(build_tag, str) else ""
        if not (
            isinstance(device_id, str) and device_id.strip() == device_id
            and device_id not in ("", ".", "..", "*") and "," not in device_id
            and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in device_id)
            and build_tag
        ):
            return {"ok": False, "code": "ERR_INVALID_PARAMS",
                    "message": "Expected one canonical device and a nonempty build tag"}
        body: dict[str, Any] = {"build_tag": build_tag}
        if suite_path is not None:
            body["suite_path"] = suite_path
        if suite_yaml is not None:
            body["suite_yaml"] = suite_yaml
        body.update({k: v for k, v in extra.items() if v is not None})
        reply = self._request(
            "POST",
            f"/api/v1/devices/{self._encode_id(device_id)}/regression",
            json_body=body,
            require_caller_header=True,
        )
        # Never coerce a list of pairs into a single-device receipt.
        if not isinstance(reply, dict):
            return {"ok": False, "error": "Expected a regression response object"}
        unambiguous = "device" not in reply and "devices" not in reply
        return checked(reply.copy(), unambiguous and run_ok(reply, device_id, build_tag))

    def baseline_diff(
        self,
        device_id: str,
        baseline_build: str,
        candidate_build: str,
    ) -> dict[str, Any]:
        """GET /api/v1/baselines/diff."""
        value = dict(
            self._request(
                "GET",
                "/api/v1/baselines/diff",
                params={
                    "device_id": device_id,
                    "baseline_build": baseline_build,
                    "candidate_build": candidate_build,
                },
            )
        )
        return checked(value, diff_ok(value, device_id, baseline_build, candidate_build),
                       (device_id, baseline_build, candidate_build))

    def hil_status(self) -> dict[str, Any]:
        """GET /api/v1/hil/status."""
        return dict(self._request("GET", "/api/v1/hil/status"))

    def hil_control(self, op: str, **params: Any) -> dict[str, Any]:
        """POST /api/v1/hil/control."""
        body: dict[str, Any] = {"op": op}
        body.update({k: v for k, v in params.items() if v is not None})
        return dict(
            self._request(
                "POST",
                "/api/v1/hil/control",
                json_body=body,
                require_caller_header=True,
            )
        )
