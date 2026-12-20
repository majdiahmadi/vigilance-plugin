import asyncio
import json
import logging
import os
import time
from collections import deque
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timedelta
from importlib.resources import files
from pathlib import Path
from threading import Lock
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from . import workflow as wf
from .monitor import Indexer, SourceError, attach, invalidate_checkpoint, monitor_loop, normalize
from .store import Problem, Store, allowed, audit, authenticate, digest, identifier, invite, session

log = logging.getLogger(__name__)
FIXTURE_AGENTS = {
    f"{number:03}": name
    for number, name in enumerate(("Harbor Gateway", "Mooring Web", "Reef Storage", "Breakwater Lab"), 1)
}


def inventory(path):
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or len(data) > 1000:
        raise ValueError("Expected at most 1000 authorized agent entries")
    return {
        wf.SelectEndpoint(id=key, label=value).id: wf.SelectEndpoint(id=key, label=value).label
        for key, value in data.items()
        if key != "000"
    }


def create_app(path=None, *, indexer=None, agents=None, background=True):
    store = Store(Path(path or os.getenv("VIGILANCE_DB", "data/vigilance.db")))
    if indexer is None:
        indexer = Indexer.from_env()
    if agents is None:
        configured = os.getenv("VIGILANCE_INVENTORY")
        agents = inventory(Path(configured) if configured else None)
    rate: dict[str, deque[float]] = {}
    rate_lock = Lock()

    @asynccontextmanager
    async def lifespan(app):
        store.migrate()
        interval = int(os.getenv("VIGILANCE_POLL_SECONDS", "10"))
        group = int(os.getenv("VIGILANCE_GROUP_MINUTES", "15"))
        if not 5 <= interval <= 60 or not 1 <= group <= 60:
            raise ValueError("Invalid poll interval or grouping window")
        task = asyncio.create_task(monitor_loop(store, indexer, interval, group)) if background else None
        if task:

            def report_failure(done):
                if not done.cancelled() and done.exception():
                    log.error("Monitor worker stopped")
                    with store.transaction(write=True) as db:
                        db.execute("UPDATE monitor SET state='monitor_stopped'")

            task.add_done_callback(report_failure)
        try:
            yield
        finally:
            if task:
                task.cancel()
                with suppress(asyncio.CancelledError, Exception):
                    await task
            if indexer:
                indexer.client.close()

    app = FastAPI(
        title="Vigilance Core",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    api = APIRouter(prefix="/api/v1")

    def response(status, code, request):
        return JSONResponse({"code": code, "request_id": request.state.request_id}, status_code=status)

    @app.middleware("http")
    async def boundary(request, call_next):
        rid = uuid4().hex
        request.state.request_id = rid
        if request.method in {"POST", "PUT", "PATCH"}:
            length = request.headers.get("content-length")
            if not length or not length.isascii() or not length.isdigit():
                return response(411, "content_length_required", request)
            if len(length) > 5 or int(length) > 32768:
                return response(413, "request_too_large", request)
        result = await call_next(request)
        result.headers["Cache-Control"] = "no-store"
        result.headers["X-Content-Type-Options"] = "nosniff"
        result.headers["X-Request-ID"] = rid
        return result

    @app.exception_handler(Problem)
    def domain_error(request, exc):
        return response(exc.status, exc.code, request)

    @app.exception_handler(RequestValidationError)
    def bad_input(request, exc):
        return response(422, "invalid_input", request)

    def limit(bucket, maximum, period):
        now = time.monotonic()
        with rate_lock:
            if len(rate) > 512:
                for key in list(rate):
                    if rate[key][-1] < now - 60:
                        del rate[key]
            if bucket not in rate and len(rate) >= 1024:
                raise Problem(429, "rate_limit")
            queue = rate.setdefault(bucket, deque())
            while queue and queue[0] <= now - period:
                queue.popleft()
            if len(queue) >= maximum:
                raise Problem(429, "rate_limit")
            queue.append(now)

    def mode(db):
        row = db.execute("SELECT * FROM workspace").fetchone()
        if row is None:
            raise Problem(503, "workspace_setup_required")
        return row

    def available(db):
        return FIXTURE_AGENTS if mode(db)["mode"] == "fixture" else agents

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.get("/readyz")
    def ready():
        with store.transaction() as db:
            workspace = db.execute("SELECT mode FROM workspace").fetchone()
            if not workspace:
                return JSONResponse({"status": "setup_required"}, status_code=503)
            state = wf.coverage(db)["state"]
            return {"status": "ok", "connector_ready": state in ("fixture", "connected")}

    @api.post("/join")
    def join(body: wf.Join, request: Request):
        limit("join", 12, 60)
        with store.transaction(write=True) as db:
            workspace = mode(db)
            entry = db.execute(
                "SELECT * FROM invites WHERE secret=? AND revoked=0 AND redeemed IS NULL AND expires>?",
                (digest(body.invite), int(time.time())),
            ).fetchone()
            if not entry:
                raise Problem(401, "invitation_invalid_used_expired_or_revoked")
            recovery = db.execute(
                """
                SELECT members.* FROM recovery_invites JOIN members ON member_id=members.id
                WHERE invite_id=?
                """,
                (entry["id"],),
            ).fetchone()
            if recovery:
                if not recovery["active"]:
                    raise Problem(401, "invitation_invalid_used_expired_or_revoked")
                member_id = recovery["id"]
                db.execute("UPDATE sessions SET revoked=1 WHERE member=?", (member_id,))
                db.execute(
                    """
                    UPDATE invites SET revoked=1 WHERE redeemed IS NULL AND id<>? AND id IN (
                        SELECT invite_id FROM recovery_invites WHERE member_id=?
                    )
                    """,
                    (entry["id"], member_id),
                )
            else:
                member_id = identifier()
                db.execute(
                    "INSERT INTO members(id,name,role) VALUES (?,?,?)",
                    (member_id, body.name, entry["role"]),
                )
            db.execute("UPDATE invites SET redeemed=? WHERE id=?", (member_id, entry["id"]))
            credential = session(db, member_id, "human", 7 * 86400)
            audit(db, member_id, "invitation.redeemed", entry["id"])
            return {
                "session": credential,
                "workspace": workspace["name"],
                "role": entry["role"],
                "api": 1,
            }

    @api.get("/me")
    def me(authorization: str | None = Header(None)):
        with store.transaction() as db:
            member = authenticate(db, authorization)
            return {key: member[key] for key in ("id", "name", "role", "scope")} | {"api": 1}

    @api.post("/agent-session")
    def agent_session(authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, human=True)
            db.execute("UPDATE sessions SET revoked=1 WHERE parent=?", (member["secret"],))
            credential = session(db, member["id"], "agent", 7 * 86400, member["secret"])
            audit(db, member["id"], "session.agent_issued", member["id"])
            return {"session": credential}

    @api.post("/logout")
    def logout(authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            db.execute("UPDATE sessions SET revoked=1 WHERE secret=?", (member["secret"],))
            audit(db, member["id"], "session.revoked", member["id"])
            return {"ok": True}

    @api.get("/team")
    def team(authorization: str | None = Header(None)):
        with store.transaction() as db:
            allowed(authenticate(db, authorization), "admin", human=True)
            return {
                "members": [
                    dict(row)
                    for row in db.execute(
                        "SELECT id,name,role,active FROM members ORDER BY name LIMIT 100"
                    )
                ],
                "invitations": [
                    dict(row)
                    for row in db.execute(
                        "SELECT id,role,expires,redeemed,revoked FROM invites ORDER BY expires DESC LIMIT 100"
                    )
                ],
            }

    @api.post("/invitations")
    def new_invite(body: wf.Invitation, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", human=True)
            return invite(db, member["id"], body.role, body.hours)

    @api.post("/invitations/{target}/revoke")
    def revoke_invite(target: wf.Id, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", human=True)
            if not db.execute("UPDATE invites SET revoked=1 WHERE id=?", (target,)).rowcount:
                raise Problem(404, "invitation_not_found")
            audit(db, member["id"], "invitation.revoked", target)
            return {"ok": True}

    @api.post("/members/{target}/recover")
    def recover(target: wf.Id, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", human=True)
            selected = db.execute(
                "SELECT role FROM members WHERE id=? AND active=1", (target,)
            ).fetchone()
            if not selected:
                raise Problem(404, "member_not_found")
            return invite(db, member["id"], selected["role"], 1, target=target)

    @api.post("/members/{target}/revoke")
    def revoke_member(target: wf.Id, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", human=True)
            if target == member["id"]:
                raise Problem(409, "cannot_revoke_own_membership")
            if not db.execute("UPDATE members SET active=0 WHERE id=?", (target,)).rowcount:
                raise Problem(404, "member_not_found")
            db.execute("UPDATE sessions SET revoked=1 WHERE member=?", (target,))
            db.execute(
                """
                UPDATE cases SET owner=NULL, status='NEW', version=version+1
                WHERE owner=? AND status IN ('IN_PROGRESS','CHANGES_REQUESTED')
                """,
                (target,),
            )
            audit(db, member["id"], "member.revoked", target)
            return {"ok": True}

    @api.get("/status")
    def status(authorization: str | None = Header(None)):
        with store.transaction() as db:
            member = authenticate(db, authorization)
            workspace = mode(db)
            return {
                "api": 1,
                "workspace": workspace["name"],
                "mode": workspace["mode"],
                "role": member["role"],
                "coverage": wf.coverage(db),
            }

    @api.get("/audit")
    def audit_list(authorization: str | None = Header(None)):
        with store.transaction() as db:
            allowed(authenticate(db, authorization), "admin", "reviewer", human=True)
            return [dict(row) for row in db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 100")]

    @api.get("/agents")
    def agent_inventory(authorization: str | None = Header(None)):
        with store.transaction() as db:
            allowed(authenticate(db, authorization), "admin", human=True)
            return [{"id": key, "name": name} for key, name in available(db).items()]

    @api.post("/endpoints")
    def select(body: wf.SelectEndpoint, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", human=True)
            name = available(db).get(body.id)
            if name is None:
                raise Problem(404, "agent_not_in_authorized_inventory")
            selected = db.execute("SELECT active FROM endpoints WHERE id=?", (body.id,)).fetchone()
            if selected and selected["active"]:
                raise Problem(409, "endpoint_already_selected")
            if db.execute("SELECT count(*) FROM endpoints WHERE active=1").fetchone()[0] >= 4:
                raise Problem(409, "endpoint_limit")
            db.execute(
                """
                INSERT INTO endpoints VALUES (?,?,?,1)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name,label=excluded.label,active=1
                """,
                (body.id, name, body.label),
            )
            invalidate_checkpoint(db)
            audit(db, member["id"], "endpoint.selected", body.id)
            return {"id": body.id}

    @api.patch("/endpoints/{endpoint}")
    def rename(endpoint: wf.AgentId, body: wf.Rename, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", human=True)
            if not db.execute(
                "UPDATE endpoints SET label=? WHERE id=? AND active=1", (body.label, endpoint)
            ).rowcount:
                raise Problem(404, "endpoint_not_selected")
            audit(db, member["id"], "endpoint.renamed", endpoint)
            return {"ok": True}

    @api.delete("/endpoints/{endpoint}")
    def remove(endpoint: wf.AgentId, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", human=True)
            if not db.execute(
                "UPDATE endpoints SET active=0 WHERE id=? AND active=1", (endpoint,)
            ).rowcount:
                raise Problem(404, "endpoint_not_selected")
            invalidate_checkpoint(db)
            audit(db, member["id"], "endpoint.unselected", endpoint)
            return {"ok": True}

    @api.get("/dashboard")
    def dashboard(authorization: str | None = Header(None)):
        with store.transaction() as db:
            member = authenticate(db, authorization)
            workspace = mode(db)
            tanks = []
            for endpoint in db.execute("SELECT * FROM endpoints WHERE active=1 ORDER BY id"):
                counts = db.execute(
                    """
                    SELECT count(*) AS total, coalesce(sum(level>=13),0) AS critical
                    FROM cases WHERE endpoint=? AND status!='RESOLVED'
                    """,
                    (endpoint["id"],),
                ).fetchone()
                visible = db.execute(
                    """
                    SELECT id, level, status, first, last FROM cases
                    WHERE endpoint=? AND status!='RESOLVED' ORDER BY level>=13 DESC,last DESC,id LIMIT 12
                    """,
                    (endpoint["id"],),
                )
                tanks.append(
                    {
                        **dict(endpoint),
                        "critical": counts["critical"],
                        "high": counts["total"] - counts["critical"],
                        "overflow": max(0, counts["total"] - 12),
                        "cases": [wf.summary(row) for row in visible],
                    }
                )
            return {
                "workspace": workspace["name"],
                "mode": workspace["mode"],
                "role": member["role"],
                "viewer": member["id"],
                "coverage": wf.coverage(db),
                "endpoints": tanks,
                "revision": db.execute("SELECT coalesce(max(seq),0) FROM audit").fetchone()[0],
            }

    @api.get("/cases")
    def cases(
        endpoint: wf.AgentId | None = None,
        state: wf.State | None = None,
        active: bool = False,
        priority: str | None = Query(None, pattern=r"^(High|Critical)$"),
        offset: int = Query(0, ge=0, le=100000),
        limit: int = Query(25, ge=1, le=50),
        authorization: str | None = Header(None),
    ):
        with store.transaction() as db:
            authenticate(db, authorization)
            filters, params = ["1=1"], []
            if endpoint is not None:
                filters.append("endpoint=?")
                params.append(endpoint)
            if state is not None:
                filters.append("status=?")
                params.append(state)
            if active:
                filters.append("status!='RESOLVED'")
            if priority is not None:
                filters.append("level>=13" if priority == "Critical" else "level<13")
            where = " AND ".join(filters)
            rows = db.execute(
                f"SELECT * FROM cases WHERE {where} ORDER BY last DESC,id LIMIT ? OFFSET ?",
                (*params, limit + 1, offset),
            ).fetchall()
            return {
                "items": [wf.summary(row) for row in rows[:limit]],
                "next_offset": offset + limit if len(rows) > limit else None,
            }

    @api.get("/cases/{case_id}")
    def case_details(case_id: wf.Id, authorization: str | None = Header(None)):
        with store.transaction() as db:
            authenticate(db, authorization)
            return wf.details(db, wf.case_row(db, case_id))

    @api.get("/cases/{case_id}/revisions")
    def revisions(case_id: wf.Id, authorization: str | None = Header(None)):
        with store.transaction() as db:
            authenticate(db, authorization)
            wf.case_row(db, case_id)
            return [
                {**dict(row), "body": json.loads(row["body"])}
                for row in db.execute(
                    "SELECT * FROM drafts WHERE case_id=? AND submitted IS NOT NULL ORDER BY id DESC LIMIT 12",
                    (case_id,),
                )
            ]

    @api.get("/cases/{case_id}/evidence")
    def evidence(
        case_id: wf.Id,
        offset: int = Query(0, ge=0, le=100000),
        limit: int = Query(20, ge=1, le=25),
        authorization: str | None = Header(None),
    ):
        with store.transaction() as db:
            authenticate(db, authorization)
            wf.case_row(db, case_id)
            rows = db.execute(
                "SELECT * FROM evidence WHERE case_id=? ORDER BY at DESC,id LIMIT ? OFFSET ?",
                (case_id, limit + 1, offset),
            ).fetchall()
            return {
                "items": [
                    {"evidence_id": row["id"], **json.loads(row["fields"])} for row in rows[:limit]
                ],
                "coverage": wf.coverage(db),
                "next_offset": offset + limit if len(rows) > limit else None,
            }

    @api.post("/cases/{case_id}/evidence/refresh")
    def refresh(case_id: wf.Id, authorization: str | None = Header(None)):
        with store.transaction() as db:
            member = authenticate(db, authorization)
            limit(f"refresh:{member['id']}", 3, 60)
            case = wf.case_row(db, case_id)
            live = mode(db)["mode"] == "live"
            if case["status"] in ("APPROVED", "RESOLVED") or not case["endpoint_selected"]:
                raise Problem(409, "case_evidence_closed")
        if not live:
            return {"state": "fixture_only", "added": 0, "coverage": "Synthetic detection records only"}
        if indexer is None:
            raise Problem(503, "indexer_not_configured")
        if not case["group_key"]:
            return {"state": "incomplete", "added": 0, "coverage": "Source address and account required"}
        try:
            end = datetime.fromisoformat(case["last"]) + timedelta(minutes=5)
            start = max(
                datetime.fromisoformat(case["first"]) - timedelta(minutes=5), end - timedelta(hours=1)
            )
            linked = json.loads(case["group_key"])
            hits = indexer.search([case["endpoint"]], start.isoformat(), end.isoformat(), linked=linked)
        except SourceError as exc:
            raise Problem(503, str(exc)) from exc
        added = 0
        invalid = False
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            wf.checked(db, case_id, case["version"])
            if not wf.case_row(db, case_id)["endpoint_selected"]:
                raise Problem(409, "case_evidence_closed")
            for hit in hits:
                try:
                    event = normalize(hit, "live", context=True)
                    if (
                        event
                        and event["endpoint"] == case["endpoint"]
                        and [event["source_address"], event["account"]] == linked
                        and start <= datetime.fromisoformat(event["at"]) <= end
                    ):
                        added += attach(db, case_id, event)
                except (ValueError, KeyError, TypeError, AttributeError):
                    invalid = True
            if added:
                db.execute(
                    "UPDATE cases SET evidence_version=evidence_version+1,version=version+1 WHERE id=?",
                    (case_id,),
                )
            audit(db, member["id"], "evidence.refreshed", case_id)
        return {
            "state": "partial" if invalid or len(hits) >= 100 else "bounded",
            "added": added,
            "window_start": start.isoformat(),
            "window_end": end.isoformat(),
        }

    @api.get("/playbook")
    def playbook(authorization: str | None = Header(None)):
        with store.transaction() as db:
            authenticate(db, authorization)
        return {
            "id": "ssh-bruteforce",
            "version": "1.0.0",
            "text": files("vigilance").joinpath("PLAYBOOK.md").read_text(encoding="utf-8"),
            "draft_schema": wf.Draft.model_json_schema(),
        }

    @api.post("/cases/{case_id}/claim")
    def claim(case_id: wf.Id, body: wf.Editing, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, human=True)
            case = wf.checked(db, case_id, body.version)
            if case["status"] == "CHANGES_REQUESTED":
                wf.own(case, member["id"], ("CHANGES_REQUESTED",))
            elif case["status"] != "NEW":
                raise Problem(409, "invalid_case_state")
            wf.transition(db, case, member["id"], "IN_PROGRESS", owner=member["id"])
            return {"version": body.version + 1}

    @api.put("/cases/{case_id}/draft")
    def draft(case_id: wf.Id, body: wf.SaveDraft, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            return wf.save_draft(db, wf.checked(db, case_id, body.version), member["id"], body.draft)

    @api.post("/cases/{case_id}/comments")
    def comment(case_id: wf.Id, body: wf.Comment, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, human=True)
            if wf.case_row(db, case_id)["status"] == "RESOLVED":
                raise Problem(409, "case_closed")
            db.execute(
                "INSERT INTO comments(case_id,author,body,at) VALUES (?,?,?,?)",
                (case_id, member["id"], body.text, wf.timestamp()),
            )
            audit(db, member["id"], "comment.added", case_id)
            return {"ok": True}

    @api.post("/cases/{case_id}/submit")
    def submit(case_id: wf.Id, body: wf.Submit, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, human=True)
            wf.submit(db, wf.checked(db, case_id, body.version), member["id"], body.revision)
            return {"version": body.version + 1}

    @api.post("/cases/{case_id}/review")
    def review(case_id: wf.Id, body: wf.Review, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", "reviewer", human=True)
            wf.review(db, wf.checked(db, case_id, body.version), member["id"], body)
            return {"version": body.version + 1}

    @api.post("/cases/{case_id}/resolve")
    def resolve(case_id: wf.Id, body: wf.Resolve, authorization: str | None = Header(None)):
        with store.transaction(write=True) as db:
            member = authenticate(db, authorization)
            allowed(member, "admin", "reviewer", human=True)
            case = wf.checked(db, case_id, body.version)
            if case["status"] != "APPROVED" or case["owner"] == member["id"]:
                raise Problem(409, "independent_approved_case_required")
            db.execute(
                "INSERT INTO reviews(draft,reviewer,decision,reason,at) VALUES (?,?,?,?,?)",
                (case["snapshot"], member["id"], "resolve", body.reason, wf.timestamp()),
            )
            wf.transition(db, case, member["id"], "RESOLVED")
            return {"version": body.version + 1}

    app.include_router(api)
    return app
