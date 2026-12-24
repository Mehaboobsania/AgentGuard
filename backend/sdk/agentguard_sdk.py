"""
Tiny AgentGuard Python SDK.

This SDK does ZERO authorization logic -- it is a thin HTTP client. The
backend gateway is the sole authority on ALLOW / DENY / APPROVAL decisions.
An agent (or a raw curl/requests call) MUST go through /gateway/action.

Two clients are provided:

* ``AgentGuard``        -- what an autonomous agent uses (Bearer agent key).
* ``AgentGuardConsole`` -- what an operator tool uses (session cookie/Bearer
                           operator key) to review approvals and the audit log.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

import requests


class AgentGuardError(RuntimeError):
    """Raised when the AgentGuard API returns a non-2xx response."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(f"AgentGuard API error {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail


def _detail(resp: requests.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            return str(data.get("detail") or data)[:500]
        return str(data)[:500]
    except ValueError:
        return resp.text[:500]


def _check(resp: requests.Response) -> dict:
    if resp.status_code >= 400:
        raise AgentGuardError(resp.status_code, _detail(resp))
    if resp.status_code == 204 or not resp.content:
        return {}
    return resp.json()


class AgentGuard:
    """Agent-side client. Authenticates with an AgentGuard-issued agent API key."""

    def __init__(self, base_url: str, api_key: str, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        })

    def execute(
        self,
        tool: str,
        arguments: dict,
        user_id: str = "",
        context: Optional[dict] = None,
        agent_id: str = "",
    ) -> dict:
        """Submit a tool call to the gateway. Returns the gateway verdict."""
        payload = {
            "agent_id": agent_id, "user_id": user_id, "tool": tool,
            "arguments": arguments or {}, "context": context or {},
        }
        resp = self.session.post(f"{self.base_url}/gateway/action", json=payload, timeout=self.timeout)
        return _check(resp)

    def get_action(self, action_request_id: str) -> dict:
        resp = self.session.get(f"{self.base_url}/actions/{action_request_id}", timeout=self.timeout)
        return _check(resp)

    def wait_for_approval(self, action_request_id: str, poll_interval: float = 1.0, max_wait: float = 60.0) -> dict:
        """Poll until a pending action is resolved (executed, denied, or expired)."""
        waited = 0.0
        while waited < max_wait:
            data = self.get_action(action_request_id)
            if data.get("status") not in ("RECEIVED", "WAITING_APPROVAL"):
                return data
            time.sleep(poll_interval)
            waited += poll_interval
        return {"status": "TIMEOUT", "id": action_request_id}

    def health_check(self) -> dict:
        resp = self.session.get(f"{self.base_url}/health/live", timeout=self.timeout)
        return _check(resp)


class AgentGuardConsole:
    """Operator-side client (admin / approver / auditor)."""

    def __init__(self, base_url: str, api_key: Optional[str] = None, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})
        if api_key:
            self.session.headers["Authorization"] = f"Bearer {api_key}"

    def _request(self, method: str, path: str, **kwargs) -> dict:
        kwargs.setdefault("timeout", self.timeout)
        resp = self.session.request(method, f"{self.base_url}{path}", **kwargs)
        return _check(resp)

    def login(self, api_key: str) -> dict:
        """Sign in with an operator API key; the session cookie is kept by this client."""
        data = self._request("POST", "/auth/login", json={"api_key": api_key})
        self.session.headers.pop("Authorization", None)
        return data

    def logout(self) -> dict:
        return self._request("POST", "/auth/logout")

    def me(self) -> dict:
        return self._request("GET", "/auth/me")

    def system_status(self) -> dict:
        return self._request("GET", "/system/status")

    def list_agents(self) -> list:
        return self._request("GET", "/agents")

    def create_agent(self, name: str, permissions: list, owner: str = "", description: str = "", risk_level: str = "MEDIUM") -> dict:
        return self._request("POST", "/agents", json={
            "name": name, "permissions": permissions, "owner": owner,
            "description": description, "risk_level": risk_level,
        })

    def set_agent_status(self, agent_id: str, status: str) -> dict:
        return self._request("PATCH", f"/agents/{agent_id}", json={"status": status})

    def set_kill_switch(self, enabled: bool) -> dict:
        return self._request("POST", "/system/kill-switch", json={"enabled": enabled})

    def list_policies(self, **params) -> list:
        return self._request("GET", "/policies", params=params)

    def create_policy(self, name: str, tool: str, effect: str, description: str = "",
                      agent_id: Optional[str] = None, condition_field: str = "always",
                      condition_operator: str = "always", condition_value: Optional[float] = None,
                      priority: int = 10) -> dict:
        return self._request("POST", "/policies", json={
            "name": name, "tool": tool, "effect": effect, "description": description,
            "agent_id": agent_id, "condition_field": condition_field,
            "condition_operator": condition_operator, "condition_value": condition_value,
            "priority": priority,
        })

    def list_actions(self, **params) -> dict:
        return self._request("GET", "/actions", params=params)

    def list_approvals(self, status: Optional[str] = None) -> list:
        params = {"status": status} if status else {}
        return self._request("GET", "/approvals", params=params)

    def approve(self, approval_id: str, note: str = "") -> dict:
        return self._request("POST", f"/approvals/{approval_id}/approve", json={"note": note})

    def deny(self, approval_id: str, reason: str = "") -> dict:
        return self._request("POST", f"/approvals/{approval_id}/deny", json={"reason": reason})

    def list_audit_events(self, **params) -> dict:
        return self._request("GET", "/audit-events", params=params)

    def verify_audit_chain(self) -> dict:
        return self._request("GET", "/audit-events/verify")

    def list_alerts(self, **params) -> dict:
        return self._request("GET", "/alerts", params=params)
