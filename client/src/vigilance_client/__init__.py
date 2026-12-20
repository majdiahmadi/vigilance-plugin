import argparse
import getpass
import json
import os
import re
import ssl
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import keyring

CASE = re.compile(r"[0-9a-f]{32}")
PROFILE = re.compile(r"[A-Za-z0-9_-]{1,40}")
SERVICE = "Vigilance Core"
ACTIONS = ("claim", "comment", "submit", "approve", "request-changes", "resolve")


class ClientError(Exception):
    pass


def origin(value):
    parsed = urlsplit(value)
    local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if (
        (parsed.scheme != "https" and not (parsed.scheme == "http" and local))
        or not parsed.hostname
        or parsed.username is not None
        or parsed.fragment
        or parsed.query
        or parsed.path not in ("", "/")
        or "\\" in value
        or any(c.isspace() for c in value)
    ):
        raise ClientError("invalid_core_origin")
    return value.rstrip("/")


def call(base, method, route, secret=None, payload=None, params=None):
    headers = {"Accept": "application/json"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    if method in ("POST", "PUT", "PATCH") and payload is None:
        headers["Content-Length"] = "0"
    try:
        ca = os.getenv("VIGILANCE_CORE_CA")
        trust = ssl.create_default_context()
        if ca:
            trust.load_verify_locations(ca)
        with (
            httpx.Client(verify=trust, timeout=8, follow_redirects=False, trust_env=False) as http,
            http.stream(
                method, origin(base) + "/api/v1" + route, headers=headers, json=payload, params=params
            ) as response,
        ):
            if 300 <= response.status_code < 400:
                raise ClientError("core_redirect_refused")
            raw = bytearray()
            for chunk in response.iter_bytes(chunk_size=65536):
                raw.extend(chunk)
                if len(raw) > 2 * 1024 * 1024:
                    raise ClientError("core_response_too_large")
            data = json.loads(raw)
            if response.is_error:
                code = data.get("code") if isinstance(data, dict) else None
                if code and re.fullmatch(r"[a-z_]{1,70}", code):
                    raise ClientError(code)
                raise ClientError(f"core_http_{response.status_code}")
            return data
    except httpx.TimeoutException as exc:
        raise ClientError("core_timeout") from exc
    except (httpx.HTTPError, ssl.SSLError) as exc:
        raise ClientError("core_network_or_tls_error") from exc
    except ValueError as exc:
        raise ClientError("incompatible_core_response") from exc


def backend():
    vault = keyring.get_keyring()
    supported = {
        "keyring.backends.Windows.WinVaultKeyring",
        "keyring.backends.macOS.Keyring",
        "keyring.backends.SecretService.Keyring",
        "keyring.backends.libsecret.Keyring",
    }
    candidates = getattr(vault, "backends", [vault])
    for candidate in candidates:
        qualified = f"{type(candidate).__module__}.{type(candidate).__name__}"
        if qualified in supported:
            return candidate
    raise ClientError("supported_os_credential_store_required")


def vault_slot(profile, scope):
    if not PROFILE.fullmatch(profile):
        raise ClientError("invalid_profile")
    return f"{profile}:{scope}"


def record(vault, profile, scope):
    stored = vault.get_password(SERVICE, vault_slot(profile, scope))
    if not stored:
        raise ClientError("join_workspace_required")
    return json.loads(stored)


def save(vault, profile, scope, base, secret):
    vault.set_password(
        SERVICE, vault_slot(profile, scope), json.dumps({"origin": base, "session": secret})
    )


def join(vault, profile, base, name, recovery=False):
    base = origin(base)
    stored = vault.get_password(SERVICE, vault_slot(profile, "human"))
    if stored and (not recovery or json.loads(stored)["origin"] != base):
        raise ClientError("profile_in_use_sign_out_first")
    if not sys.stdin.isatty():
        raise ClientError("interactive_terminal_required")
    entered = getpass.getpass("One-time invitation: ")
    result = call(base, "POST", "/join", payload={"invite": entered, "name": name})
    if result.get("api") != 1:
        raise ClientError("core_upgrade_required")
    human = result["session"]
    try:
        agent = call(base, "POST", "/agent-session", human)["session"]
        save(vault, profile, "human", base, human)
        save(vault, profile, "agent", base, agent)
    except (ClientError, keyring.errors.KeyringError):
        try:
            call(base, "POST", "/logout", human)
        except ClientError:
            pass
        raise
    return {"workspace": result["workspace"], "role": result["role"]}


def logout(vault, profile, retry=False):
    try:
        current = record(vault, profile, "human")
    except ClientError:
        current = None
    if current:
        try:
            call(current["origin"], "POST", "/logout", current["session"])
        except ClientError as exc:
            if str(exc) not in ("session_expired_or_revoked", "session_required") and not retry:
                raise
    for scope in ("human", "agent"):
        slot = vault_slot(profile, scope)
        if vault.get_password(SERVICE, slot):
            vault.delete_password(SERVICE, slot)
    return {"signed_out": True, "local_only_requested": retry}


def agent_operation(op, body):
    case_id = body.get("case_id", "")
    offset = body.get("offset", 0)
    if type(offset) is not int or not 0 <= offset <= 100000:
        raise ClientError("invalid_offset")
    if op in ("case", "evidence", "refresh", "draft", "revisions"):
        if not isinstance(case_id, str) or not CASE.fullmatch(case_id):
            raise ClientError("invalid_case_id")
        route = f"/cases/{case_id}"
        if op == "case":
            return "GET", route, None, None
        if op == "evidence":
            return "GET", route + "/evidence", None, {"offset": offset}
        if op == "revisions":
            return "GET", route + "/revisions", None, None
        if op == "refresh":
            return "POST", route + "/evidence/refresh", None, None
        return (
            "PUT",
            route + "/draft",
            {"version": body.get("version"), "draft": body.get("draft")},
            None,
        )
    if op == "cases":
        params = {"offset": offset}
        for key in ("state", "priority", "endpoint", "active"):
            if key in body:
                params[key] = body[key]
        return "GET", "/cases", None, params
    if op in ("dashboard", "status", "playbook"):
        return "GET", "/" + op, None, None
    raise ClientError("operation_not_allowed")


def human_command(args, vault):
    profile = args.profile
    if args.command == "join":
        return join(vault, profile, args.url, args.name, args.recover)
    if args.command == "logout":
        return logout(vault, profile, args.forget)
    stored = record(vault, profile, "human")

    def request(method, route, payload=None):
        return call(stored["origin"], method, route, stored["session"], payload)

    if args.command == "renew-agent":
        secret = request("POST", "/agent-session")["session"]
        save(vault, profile, "agent", stored["origin"], secret)
        return {"connected": True}
    if args.command in ("dashboard", "team", "agents", "status", "audit"):
        return request("GET", "/" + args.command)
    if args.command == "invite":
        return request("POST", "/invitations", {"role": args.role, "hours": args.hours})
    if args.command == "recover":
        if not CASE.fullmatch(args.id):
            raise ClientError("invalid_target")
        confirm(f"Issue a recovery invite for member {args.id}")
        return request("POST", f"/members/{args.id}/recover")
    if args.command == "revoke":
        if not CASE.fullmatch(args.id):
            raise ClientError("invalid_target")
        confirm(f"Revoke {args.kind} {args.id}")
        return request("POST", f"/{args.kind}/{args.id}/revoke")
    if args.command == "endpoint":
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", args.id):
            raise ClientError("invalid_endpoint")
        if args.operation == "select":
            return request("POST", "/endpoints", {"id": args.id, "label": args.label})
        if args.operation == "rename":
            return request("PATCH", f"/endpoints/{args.id}", {"label": args.label})
        confirm(f"Unselect endpoint {args.id}")
        return request("DELETE", f"/endpoints/{args.id}")

    if not CASE.fullmatch(args.id):
        raise ClientError("invalid_case_id")
    path = f"/cases/{args.id}"
    current = request("GET", path)
    if args.command == "case":
        return current
    fields = {"version": current["version"]}
    action = args.command
    if action == "comment":
        fields = {"text": input("Comment: ")}
        action = "comments"
    elif action == "draft":
        body = json.loads(Path(args.file).read_text(encoding="utf-8"))
        fields["draft"] = body
        return request("PUT", path + "/draft", fields)
    elif action in ("submit", "approve", "request-changes"):
        revision = current["revision"]
        if not revision:
            raise ClientError("case_has_no_draft")
        if args.revision != revision["id"]:
            raise ClientError("revision_changed_review_current_case")
        confirm(f"{action} revision {args.revision} for case {args.id}")
        fields["revision"] = args.revision
        if action != "submit":
            fields["decision"] = action.replace("-", "_")
            fields["reason"] = input("Reason: ")
            action = "review"
    elif action == "resolve":
        confirm(f"Record resolution of case {args.id}")
        fields["reason"] = input("Reason: ")
    return request("POST", f"{path}/{action}", fields)


def confirm(action):
    if not sys.stdin.isatty():
        raise ClientError("interactive_terminal_required")
    if input(f"{action}. Type yes to confirm: ") != "yes":
        raise ClientError("cancelled")


def main():
    parser = argparse.ArgumentParser(prog="vigilance")
    parser.add_argument("--profile", default=os.getenv("VIGILANCE_PROFILE", "default"))
    commands = parser.add_subparsers(dest="command", required=True)
    connect = commands.add_parser("join")
    connect.add_argument("url")
    connect.add_argument("--name", required=True)
    connect.add_argument("--recover", action="store_true")
    signout = commands.add_parser("logout")
    signout.add_argument(
        "--forget", action="store_true", help="Forget locally if Core cannot be reached"
    )
    for name in ("dashboard", "team", "agents", "status", "audit", "renew-agent"):
        commands.add_parser(name)
    invitation = commands.add_parser("invite")
    invitation.add_argument("role", choices=("admin", "analyst", "reviewer"))
    invitation.add_argument("--hours", type=int, default=24)
    commands.add_parser("recover").add_argument("id")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("kind", choices=("members", "invitations"))
    revoke.add_argument("id")
    endpoint = commands.add_parser("endpoint")
    endpoint.add_argument("operation", choices=("select", "rename", "remove"))
    endpoint.add_argument("id")
    endpoint.add_argument("--label")
    for action in ("case", "draft", *ACTIONS):
        command = commands.add_parser(action)
        command.add_argument("id")
        if action in ("submit", "approve", "request-changes"):
            command.add_argument("--revision", type=int, required=True)
        if action == "draft":
            command.add_argument("file")
    relay = commands.add_parser("agent-request", help=argparse.SUPPRESS)
    relay.add_argument("operation")
    relay.add_argument("case_id", nargs="?")
    args = parser.parse_args()
    try:
        vault = backend()
        if args.command == "agent-request":
            if args.case_id and args.operation == "cases":
                endpoint, _, offset = args.case_id.partition(":")
                fields = {"endpoint": endpoint, "active": True, "offset": int(offset)}
            elif args.case_id or args.operation == "dashboard":
                fields = {"case_id": args.case_id} if args.case_id else {}
            else:
                fields = json.loads(sys.stdin.read(32769) or "{}")
            if not isinstance(fields, dict):
                raise ClientError("invalid_adapter_input")
            method, route, payload, params = agent_operation(args.operation, fields)
            stored = record(vault, args.profile, "agent")
            result = call(stored["origin"], method, route, stored["session"], payload, params)
        else:
            result = human_command(args, vault)
        print(
            json.dumps(result, ensure_ascii=True, indent=None if args.command == "agent-request" else 2)
        )
    except (ClientError, OSError, ValueError, EOFError, keyring.errors.KeyringError) as exc:
        message = str(exc) if isinstance(exc, ClientError) else "local_input_or_credential_store_error"
        if args.command == "agent-request":
            print(json.dumps({"error": message}))
        else:
            print(message, file=sys.stderr)
        raise SystemExit(1) from None
