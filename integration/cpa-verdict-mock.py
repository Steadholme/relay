#!/usr/bin/env python3

import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MAX_BODY_BYTES = 16 * 1024
DENY_RESOURCE_ID = "beta.json"
UNAVAILABLE_RESOURCE_ID = "unavailable.json"
DECISION_ID = "dec_0123456789abcdef0123456789abcdef"
SAFE_RESOURCE_ID = re.compile(r"^[A-Za-z0-9*][A-Za-z0-9._*@:-]{0,255}$", re.ASCII)
SAFE_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", re.ASCII)
SAFE_STATE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", re.ASCII)
PROVIDERS = {"anthropic", "codex", "antigravity", "kimi", "xai"}


class InvalidRequest(ValueError):
    pass


def require_exact_keys(value, expected):
    if type(value) is not dict or set(value) != expected:
        raise InvalidRequest("unexpected JSON shape")


def reject_duplicate_keys(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise InvalidRequest("duplicate JSON key")
        value[key] = item
    return value


def valid_resource_id(permission, resource_type, resource_id):
    if type(resource_id) is not str or not SAFE_RESOURCE_ID.fullmatch(resource_id):
        return False
    if permission == "cpa.account.read" and resource_type == "cpa-account":
        return resource_id == "*"
    if permission in {"cpa.account.delete", "cpa.account.disable"} and resource_type == "cpa-account":
        return bool(SAFE_FILE_NAME.fullmatch(resource_id))
    if permission == "cpa.account.delete" and resource_type == "cpa-oauth-session":
        return bool(SAFE_STATE.fullmatch(resource_id))
    if permission == "cpa.oauth.callback" and resource_type == "cpa-oauth-session":
        return bool(SAFE_STATE.fullmatch(resource_id))
    if permission == "cpa.account.create" and resource_type == "cpa-account":
        return resource_id in PROVIDERS
    if permission == "cpa.oauth.start" and resource_type == "cpa-provider":
        return resource_id in PROVIDERS
    if permission == "cpa.model-alias.manage" and resource_type == "cpa-model-alias":
        return resource_id == "*"
    if permission == "cpa.config.read" and resource_type == "cpa-channel":
        return resource_id != "*"
    if permission in {"cpa.config.read", "cpa.config.write"} and resource_type == "cpa-config":
        return resource_id == "excluded-models"
    return False


def validate_check(payload, expected_subject):
    require_exact_keys(payload, {"subject", "permission", "resource", "context", "risk"})
    require_exact_keys(payload["resource"], {"type", "id"})
    require_exact_keys(payload["context"], {"zone", "mfa", "ip", "request_id", "break_glass"})

    subject = payload["subject"]
    permission = payload["permission"]
    resource_type = payload["resource"]["type"]
    resource_id = payload["resource"]["id"]
    risk = payload["risk"]
    context = payload["context"]

    if subject != expected_subject:
        raise InvalidRequest("unexpected subject")
    if type(permission) is not str or type(resource_type) is not str or type(risk) is not str:
        raise InvalidRequest("invalid tuple type")
    expected_risk = {
        ("cpa.account.read", "cpa-account"): "medium",
        ("cpa.account.disable", "cpa-account"): "high",
        ("cpa.account.delete", "cpa-account"): "critical",
        ("cpa.account.delete", "cpa-oauth-session"): "critical",
        ("cpa.oauth.callback", "cpa-oauth-session"): "critical",
        ("cpa.account.create", "cpa-account"): "critical",
        ("cpa.oauth.start", "cpa-provider"): "high",
        ("cpa.model-alias.manage", "cpa-model-alias"): "high",
        ("cpa.config.read", "cpa-channel"): "low",
        ("cpa.config.read", "cpa-config"): "low",
        ("cpa.config.write", "cpa-config"): "high",
    }.get((permission, resource_type))
    if expected_risk is None or risk != expected_risk:
        raise InvalidRequest("invalid authorization tuple")
    if not valid_resource_id(permission, resource_type, resource_id):
        raise InvalidRequest("invalid resource identifier")
    if context != {
        "zone": "internal",
        "mfa": False,
        "ip": None,
        "request_id": None,
        "break_glass": False,
    }:
        raise InvalidRequest("invalid authorization context")
    return resource_id


class VerdictHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "cpa-verdict-mock"
    sys_version = ""

    def log_message(self, _format, *_args):
        return

    def send_payload(self, status, payload, extra_headers=None):
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for name, value in extra_headers or ():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def reject(self, status, error, extra_headers=None):
        self.send_payload(status, {"error": error}, extra_headers)

    def do_POST(self):
        if self.path != "/api/v2/check":
            self.reject(404, "not found")
            return
        authorization = self.headers.get_all("Authorization", [])
        if authorization != ["Bearer " + self.server.decision_token]:
            self.reject(401, "unauthorized", [("WWW-Authenticate", "Bearer")])
            return
        if self.headers.get_all("Content-Type", []) != ["application/json"]:
            self.reject(415, "unsupported media type")
            return
        if self.headers.get_all("Transfer-Encoding", []):
            self.reject(400, "invalid request")
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit() or str(int(lengths[0])) != lengths[0]:
            self.reject(400, "invalid request")
            return
        body_length = int(lengths[0])
        if body_length <= 0 or body_length > MAX_BODY_BYTES:
            self.reject(400, "invalid request")
            return
        body = self.rfile.read(body_length)
        if len(body) != body_length:
            self.reject(400, "invalid request")
            return
        try:
            payload = json.loads(body, object_pairs_hook=reject_duplicate_keys)
            resource_id = validate_check(payload, self.server.expected_subject)
        except (InvalidRequest, json.JSONDecodeError, UnicodeDecodeError, TypeError, ValueError):
            self.reject(400, "invalid request")
            return

        evaluated_at = int(time.time())
        if resource_id == DENY_RESOURCE_ID:
            self.send_payload(
                200,
                {
                    "decision": "Deny",
                    "reason": "no-grant-path",
                    "epoch": 42,
                    "evaluated_at": evaluated_at,
                    "decision_id": DECISION_ID,
                    "evidence": [],
                },
            )
            return
        if resource_id == UNAVAILABLE_RESOURCE_ID:
            self.send_payload(
                503,
                {
                    "decision": "Indeterminate",
                    "reason": "store-unavailable",
                    "epoch": 0,
                    "evaluated_at": evaluated_at,
                    "evidence": [],
                },
            )
            return
        self.send_payload(
            200,
            {
                "decision": "Allow",
                "reason": "allow-direct",
                "epoch": 42,
                "evaluated_at": evaluated_at,
                "decision_id": DECISION_ID,
                "evidence": [
                    {
                        "edge_id": "edge-cpa-smoke",
                        "source_grant_id": "grant-cpa-smoke",
                        "effect": "allow",
                        "path": ["edge-cpa-smoke"],
                        "condition_result": None,
                    }
                ],
            },
        )

    def do_GET(self):
        self.reject(405, "method not allowed", [("Allow", "POST")])

    do_DELETE = do_GET
    do_PATCH = do_GET
    do_PUT = do_GET


def main():
    decision_token = os.environ.get("VERDICT_MOCK_TOKEN", "")
    expected_subject = os.environ.get("VERDICT_MOCK_SUBJECT", "user:step7-user")
    if not decision_token or any(ord(character) < 0x21 or ord(character) > 0x7E for character in decision_token):
        raise SystemExit("VERDICT_MOCK_TOKEN is required")
    if not expected_subject.startswith("user:") or not SAFE_RESOURCE_ID.fullmatch(expected_subject):
        raise SystemExit("VERDICT_MOCK_SUBJECT is invalid")
    port_raw = os.environ.get("VERDICT_MOCK_PORT", "9140")
    if not port_raw.isdigit() or str(int(port_raw)) != port_raw or not 1 <= int(port_raw) <= 65535:
        raise SystemExit("VERDICT_MOCK_PORT is invalid")

    server = ThreadingHTTPServer(("0.0.0.0", int(port_raw)), VerdictHandler)
    server.daemon_threads = True
    server.decision_token = decision_token
    server.expected_subject = expected_subject
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
