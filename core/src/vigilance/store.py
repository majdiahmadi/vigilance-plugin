import hashlib
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path


def timestamp() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def token() -> str:
    return secrets.token_urlsafe(32)


def identifier() -> str:
    return secrets.token_hex(16)


class Problem(Exception):
    def __init__(self, status: int, code: str):
        self.status = status
        self.code = code
        super().__init__(code)


class Store:
    def __init__(self, path: Path):
        self.path = path

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 5000")
        return db

    @contextmanager
    def transaction(self, write=False):
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def migrate(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        script = files("vigilance").joinpath("schema.sql").read_text(encoding="utf-8")
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode = WAL")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > 2:
                raise RuntimeError("Database schema is newer than this Core")
            if version == 0:
                db.executescript(script)
                version = 1
            if version == 1:
                db.executescript(
                    files("vigilance").joinpath("migration_002.sql").read_text(encoding="utf-8")
                )

    def backup(self, target: Path):
        if target.exists() or target.resolve() == self.path.resolve():
            raise ValueError("Backup target must be a new file")
        with closing(self.connect()) as source, closing(sqlite3.connect(target)) as copy:
            source.backup(copy)
            if copy.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Backup integrity check failed")

    def prune_resolved(self, days: int, backup: Path | None = None) -> int:
        if not 7 <= days <= 3650:
            raise ValueError("Resolved case retention must be between 7 and 3650 days")
        cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat(timespec="milliseconds")
        if backup is not None:
            self.backup(backup)
        with self.transaction(write=backup is not None) as db:
            cases = db.execute(
                """
                SELECT cases.id FROM cases JOIN audit ON audit.target=cases.id
                WHERE cases.status='RESOLVED' AND audit.action='case.approved.resolved'
                GROUP BY cases.id HAVING max(audit.at) < ?
                ORDER BY max(audit.at), cases.id LIMIT 100
                """,
                (cutoff,),
            ).fetchall()
            if backup is not None:
                for case in cases:
                    key = (case["id"],)
                    db.execute(
                        "DELETE FROM reviews WHERE draft IN (SELECT id FROM drafts WHERE case_id=?)", key
                    )
                    db.execute("DELETE FROM drafts WHERE case_id=?", key)
                    db.execute("DELETE FROM comments WHERE case_id=?", key)
                    db.execute("DELETE FROM evidence WHERE case_id=?", key)
                    db.execute("DELETE FROM cases WHERE id=?", key)
                    audit(db, None, "retention.case_purged", case["id"])
            return len(cases)


def audit(db, actor, action, target):
    db.execute(
        "INSERT INTO audit (actor, action, target, at) VALUES (?,?,?,?)",
        (actor, action, target, timestamp()),
    )


def invite(db, actor, role, hours, target=None):
    secret = token()
    invitation_id = identifier()
    db.execute(
        "INSERT INTO invites(id, secret, role, expires) VALUES (?,?,?,?)",
        (invitation_id, digest(secret), role, int(time.time()) + hours * 3600),
    )
    if target:
        db.execute("INSERT INTO recovery_invites VALUES (?,?)", (invitation_id, target))
    audit(db, actor, "invitation.created", invitation_id)
    return {"id": invitation_id, "invite": secret}


def bootstrap(store, name, mode):
    with store.transaction(write=True) as db:
        if db.execute("SELECT 1 FROM workspace").fetchone():
            raise Problem(409, "workspace_already_initialized")
        db.execute("INSERT INTO workspace VALUES (1, ?, ?)", (name, mode))
        return invite(db, None, "admin", 1)


def session(db, member, scope, lifetime, parent=None):
    secret = token()
    db.execute(
        "INSERT INTO sessions(secret, member, scope, expires, parent) VALUES (?,?,?,?,?)",
        (digest(secret), member, scope, int(time.time()) + lifetime, parent),
    )
    return secret


def authenticate(db, header):
    if not header or not header.startswith("Bearer ") or len(header) > 128:
        raise Problem(401, "session_required")
    key = digest(header[7:])
    row = db.execute(
        """
        SELECT members.*, sessions.scope, sessions.secret, sessions.expires
        FROM sessions JOIN members ON member=members.id
        WHERE sessions.secret=? AND active=1 AND sessions.revoked=0 AND sessions.expires>?
        AND (parent IS NULL OR EXISTS (
          SELECT 1 FROM sessions AS p WHERE p.secret=sessions.parent AND p.revoked=0 AND p.expires>?
        ))
        """,
        (key, int(time.time()), int(time.time())),
    ).fetchone()
    if row is None:
        raise Problem(401, "session_expired_or_revoked")
    return row


def allowed(member, *roles, human=False):
    if (roles and member["role"] not in roles) or (human and member["scope"] != "human"):
        raise Problem(403, "permission_denied")
