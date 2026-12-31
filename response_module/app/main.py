"""Terminal entry point: python -m app.main --help."""

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path

from app.actions.endpoint.native import process_info
from app.actions.network.nftables import NftablesAdapter
from app.errors import SIEMError, ValidationError
from app.models.action import CATALOGUE
from app.runtime import ResponseSystem
from app.security.authorization import require
from app.storage.action_store import ActionStore
from app.utils import atomic_write, digest, identifier, now, read_json, strict_json


def output(value):
    # JSON encoding escapes terminal control characters in untrusted alert text.
    print(json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False), flush=True)


def token_path(root, username):
    identifier(username, "username")
    base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / ".local/share")))
    return base / "siem-response" / digest(str(root))[:20] / f"{username}.session"


def password(prompt="Password: ", confirm=False):
    if not sys.stdin.isatty():
        raise ValidationError("Password entry requires an interactive terminal")
    value = getpass.getpass(prompt)
    if confirm and value != getpass.getpass("Confirm password: "):
        raise ValidationError("Passwords do not match")
    return value


def parser():
    p = argparse.ArgumentParser(description="Offline AI-assisted SIEM response engine; no web server.")
    p.add_argument("--project", type=Path, default=Path(__file__).resolve().parents[1], help="Project root containing config/ and data/")
    p.add_argument("--user", default=os.environ.get("SIEM_USER", "admin"), help="Authenticated terminal operator (default admin)")
    commands = p.add_subparsers(dest="command", required=True)
    for name in ("init", "login", "logout", "status", "catalog", "doctor", "firewall-init"):
        commands.add_parser(name)
    add = commands.add_parser("users-add")
    add.add_argument("username")
    add.add_argument("--role", choices=["admin", "analyst", "viewer"], required=True)
    submit = commands.add_parser("submit")
    submit.add_argument("file", type=Path)
    submit.add_argument("--process", action="store_true", help="Run one worker tick after ingestion")
    worker = commands.add_parser("worker")
    worker.add_argument("--once", action="store_true")
    worker.add_argument("--watch", action="store_true", help="Also ingest complete *.json files from data/alerts/inbox")
    for name in ("alerts", "actions", "incidents"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--id")
        if name == "actions":
            cmd.add_argument("--status")
    manual = commands.add_parser("manual")
    manual.add_argument("--alert", required=True)
    manual.add_argument("--code", required=True, choices=list(CATALOGUE))
    manual.add_argument("--target")
    params = manual.add_mutually_exclusive_group()
    params.add_argument("--params", default="{}", help="JSON object; --params-file is easier in PowerShell")
    params.add_argument("--params-file", type=Path)
    manual.add_argument("--reason", required=True)
    manual.add_argument("--request-id")
    for name in ("run", "reconcile"):
        commands.add_parser(name).add_argument("action_id")
    approvals = commands.add_parser("approvals")
    approvals.add_argument("--all", action="store_true")
    for name in ("approve", "reject"):
        cmd = commands.add_parser(name)
        cmd.add_argument("approval_id")
        cmd.add_argument("--reason", required=True)
    for name in ("rollback", "resolve-failed", "cancel"):
        cmd = commands.add_parser(name)
        cmd.add_argument("action_id")
        cmd.add_argument("--reason", required=True)
    inbox = commands.add_parser("inbox")
    inbox.add_argument("--ack", help="Acknowledge a notification ID")
    audit = commands.add_parser("audit")
    audit.add_argument("--verify", action="store_true")
    audit.add_argument("--limit", type=int, default=100)
    identity = commands.add_parser("identity-add")
    identity.add_argument("username")
    identity.add_argument("--roles", nargs="*", default=["user"])
    issue = commands.add_parser("identity-issue")
    issue.add_argument("username")
    issue.add_argument("--kind", choices=["session", "api_key"], default="session")
    change = commands.add_parser("identity-password")
    change.add_argument("username")
    commands.add_parser("process-info").add_argument("pid", type=int)
    backup = commands.add_parser("backup")
    backup.add_argument("output", type=Path)
    return p


def dispatch(args, system):
    command = args.command
    if command == "init":
        system.auth.bootstrap(args.user, password("New administrator password (12+ characters): ", True))
        return {"initialized": True, "administrator": args.user, "mode": system.settings.mode, "next": "login"}
    if command == "login":
        token = system.auth.login(args.user, password())
        atomic_write(token_path(system.settings.root, args.user), token + "\n")
        return {"logged_in": args.user, "expires_in_seconds": system.settings["session_ttl_seconds"]}
    if command == "catalog":
        return system.executor.registry.capabilities()
    if command == "doctor":
        health = {"python": sys.version.split()[0], "mode": system.settings.mode,
                  "storage": "atomic-json", "model": system.settings["ollama_model"]}
        try:
            health["ollama"] = system.analyzer.health()
        except SIEMError as exc:
            health["ollama"] = {"reachable": False, "error": str(exc)}
        return health
    path = token_path(system.settings.root, args.user)
    if not path.is_file():
        raise ValidationError("No operator session; run login first (global --user comes before the command)")
    actor = system.auth.authenticate(path.read_text().strip())
    if command == "logout":
        system.auth.logout(actor)
        path.unlink(missing_ok=True)
        return {"logged_out": actor.username}
    if command == "users-add":
        system.auth.add_user(actor, args.username, password("New operator password: ", True), args.role)
        return {"created": args.username, "role": args.role}
    if command == "status":
        return system.status(actor)
    if command == "submit":
        result = system.submit(actor, read_json(args.file))
        if args.process:
            result["worker_tick"] = system.tick(actor)
        return result
    if command == "worker":
        while True:
            # Session revocation/expiry is honored during a long-running terminal worker.
            actor = system.auth.authenticate(path.read_text().strip())
            imports = system.import_inbox(actor) if args.watch else []
            result = system.tick(actor)
            if imports or result["analysis"] or result["completed"] or args.once:
                output({"imported": imports, **result})
            if args.once:
                return None
            time.sleep(system.settings["poll_seconds"])
    if command == "alerts":
        require(system.db, actor)
        return system.logs.get(args.id) if args.id else system.db.rows("SELECT id,status,error,created_at FROM alerts ORDER BY created_at DESC LIMIT 100")
    if command == "actions":
        require(system.db, actor)
        store = ActionStore(system.db)
        return store.get(args.id) if args.id else store.list(args.status)
    if command == "manual":
        target = args.target
        if CATALOGUE[args.code].target in {"pid", "port"}:
            try:
                target = int(target)
            except (TypeError, ValueError) as exc:
                raise ValidationError("Target must be an integer") from exc
        params = read_json(args.params_file) if args.params_file else strict_json(args.params)
        return system.actions.manual(actor, args.alert, args.code, target, params, args.reason, args.request_id)
    if command == "run":
        return system.executor.run(actor, args.action_id)
    if command == "approvals":
        require(system.db, actor)
        system.approvals.expire()
        return system.db.rows("SELECT * FROM approvals " + ("" if args.all else "WHERE status='pending' ") + "ORDER BY created_at LIMIT 100")
    if command in {"approve", "reject"}:
        return system.approvals.decide(actor, args.approval_id, command == "approve", args.reason)
    if command == "rollback":
        return system.rollback.request(actor, args.action_id, args.reason)
    if command == "cancel":
        return system.actions.cancel(actor, args.action_id, args.reason)
    if command == "reconcile":
        return system.executor.reconcile(actor, args.action_id)
    if command == "resolve-failed":
        return system.executor.resolve_failed(actor, args.action_id, args.reason)
    if command == "incidents":
        require(system.db, actor)
        return system.incidents.get(args.id) if args.id else system.db.rows("SELECT * FROM incidents ORDER BY created_at DESC LIMIT 100")
    if command == "inbox":
        require(system.db, actor)
        if args.ack:
            require(system.db, actor, "analyst")
            with system.db.transaction() as conn:
                changed = conn.execute("UPDATE notifications SET ack_by=? WHERE id=? AND ack_by IS NULL", (actor.username, args.ack)).rowcount
                if changed != 1:
                    raise ValidationError("Notification missing or already acknowledged")
                system.db.audit(conn, actor.username, "notification.acknowledged", args.ack)
        return system.db.rows("SELECT * FROM notifications WHERE ack_by IS NULL ORDER BY created_at LIMIT 100")
    if command == "audit":
        require(system.db, actor)
        if not 1 <= args.limit <= 1000:
            raise ValidationError("limit must be between 1 and 1000")
        return system.db.verify_audit() if args.verify else system.db.rows("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (args.limit,))
    if command == "identity-add":
        return system.identities.create(actor, args.username, password("New managed identity password: ", True), args.roles)
    if command == "identity-issue":
        require(system.db, actor, "analyst")
        return system.identities.issue(args.username, password("Managed identity password: "), args.kind)
    if command == "identity-password":
        require(system.db, actor, "analyst")
        system.identities.change_password(args.username, password("Current managed identity password: "), password("New password: ", True))
        return {"password_changed": args.username}
    if command == "process-info":
        require(system.db, actor)
        return process_info(args.pid)
    if command == "firewall-init":
        require(system.db, actor, "admin")
        if system.settings.mode != "live" or system.settings["network_provider"] != "nftables":
            raise ValidationError("Enable live mode and nftables explicitly before initialization")
        result = NftablesAdapter(system.settings).initialize()
        with system.db.transaction() as conn:
            system.db.audit(conn, actor.username, "firewall.initialized", "siem_response")
        return result
    if command == "backup":
        require(system.db, actor, "admin")
        destination = args.output.resolve()
        if destination.exists():
            raise ValidationError("Backup destination already exists; choose a new filename")
        destination.parent.mkdir(parents=True, exist_ok=True)
        system.db.backup(destination)
        return {"backup": str(destination), "includes": "JSON response state; also back up telemetry, configuration and file artifacts"}
    raise ValidationError("Unknown command")


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        system = ResponseSystem(args.project)
        result = dispatch(args, system)
        if result is not None:
            output(result)
        if isinstance(result, dict) and result.get("status") in {"failed", "denied", "uncertain", "rollback_uncertain"}:
            return 1
        return 0
    except KeyboardInterrupt:
        output({"stopped": True, "note": "Interrupted actions remain journaled; use actions and reconcile before retrying"})
        return 130
    except (SIEMError, OSError) as exc:
        output({"error": str(exc), "type": type(exc).__name__})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
