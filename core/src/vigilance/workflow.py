import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .monitor import band
from .store import Problem, audit, timestamp

Id = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
AgentId = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_.-]{1,64}$")]
Short = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=96)]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1200)]
Role = Literal["admin", "analyst", "reviewer"]
State = Literal["NEW", "IN_PROGRESS", "IN_REVIEW", "CHANGES_REQUESTED", "APPROVED", "RESOLVED"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Join(Input):
    name: Short
    invite: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]


class Invitation(Input):
    role: Role
    hours: int = Field(default=24, ge=1, le=168)


class SelectEndpoint(Input):
    id: AgentId
    label: Short


class Rename(Input):
    label: Short


class Editing(Input):
    version: int = Field(ge=1, strict=True)


class Comment(Input):
    text: Text


class Citations(Input):
    evidence_ids: list[Id] = Field(min_length=1, max_length=8)


class Observation(Citations):
    text: Text
    kind: Literal["observed", "interpretation"]


class Assessment(Citations):
    disposition: Literal[
        "suspected_bruteforce", "inconclusive", "likely_benign", "possible_successful_access"
    ]
    reason: Text
    limitations: list[Text] = Field(min_length=1, max_length=5)


class Recommendation(Citations):
    text: Text
    rationale: Text


class Draft(Input):
    schema_version: Literal["1"]
    case_id: Id
    playbook_id: Literal["ssh-bruteforce"]
    playbook_version: Literal["1.0.0"]
    summary: Text
    observations: list[Observation] = Field(min_length=1, max_length=8)
    assessment: Assessment
    recommendations: list[Recommendation] = Field(max_length=5)
    missing_information: list[Text] = Field(max_length=5)


class SaveDraft(Editing):
    draft: Draft


class Submit(Editing):
    revision: int = Field(ge=1, strict=True)


class Review(Submit):
    decision: Literal["approve", "request_changes"]
    reason: Text


class Resolve(Editing):
    reason: Text


def case_row(db, case_id):
    row = db.execute(
        """
        SELECT c.*, e.name AS endpoint_name, e.label AS endpoint_label, e.active AS endpoint_selected
        FROM cases c JOIN endpoints e ON c.endpoint=e.id WHERE c.id=?
        """,
        (case_id,),
    ).fetchone()
    if row is None:
        raise Problem(404, "case_not_found")
    return row


def summary(row):
    item = dict(row)
    item.pop("group_key", None)
    item["band"] = band(row["level"])
    item["mapping_reason"] = "Wazuh level 13–15" if row["level"] >= 13 else "Wazuh level 10–12"
    return item


def checked(db, case_id, version):
    case = case_row(db, case_id)
    if case["version"] != version:
        raise Problem(409, "stale_case_version")
    return case


def transition(db, case, actor, state, snapshot=None, owner=None):
    db.execute(
        """
        UPDATE cases SET status=?, version=version+1, snapshot=coalesce(?,snapshot),
        owner=coalesce(?,owner) WHERE id=?
        """,
        (state, snapshot, owner, case["id"]),
    )
    audit(db, actor, f"case.{case['status'].lower()}.{state.lower()}", case["id"])


def own(case, actor, states):
    if case["owner"] != actor:
        raise Problem(403, "case_owner_required")
    if case["status"] not in states:
        raise Problem(409, "invalid_case_state")


def save_draft(db, case, actor, draft):
    own(case, actor, ("IN_PROGRESS",))
    if draft.case_id != case["id"]:
        raise Problem(422, "draft_case_mismatch")
    cites = sorted(
        {
            citation
            for entry in [*draft.observations, draft.assessment, *draft.recommendations]
            for citation in entry.evidence_ids
        }
    )
    placeholders = ",".join("?" for _ in cites)
    found = db.execute(
        f"SELECT count(*) FROM evidence WHERE case_id=? AND id IN ({placeholders})",
        [case["id"], *cites],
    ).fetchone()[0]
    if found != len(cites):
        raise Problem(422, "invalid_evidence_citation")
    previous = db.execute(
        "SELECT id FROM drafts WHERE case_id=? AND author=? AND submitted IS NULL ORDER BY id DESC LIMIT 1",
        (case["id"], actor),
    ).fetchone()
    args = (draft.model_dump_json(), case["evidence_version"], timestamp())
    if previous:
        revision = previous["id"]
        db.execute("UPDATE drafts SET body=?, evidence_version=?, saved=? WHERE id=?", (*args, revision))
    else:
        revision = db.execute(
            "INSERT INTO drafts(case_id,author,body,evidence_version,saved) VALUES (?,?,?,?,?)",
            (case["id"], actor, *args),
        ).lastrowid
    db.execute("UPDATE cases SET version=version+1 WHERE id=?", (case["id"],))
    audit(db, actor, "draft.saved", case["id"])
    return {"revision": revision, "version": case["version"] + 1}


def submit(db, case, actor, revision):
    own(case, actor, ("IN_PROGRESS",))
    row = db.execute("SELECT * FROM drafts WHERE id=? AND case_id=?", (revision, case["id"])).fetchone()
    if (
        not row
        or row["author"] != actor
        or row["submitted"]
        or row["evidence_version"] != case["evidence_version"]
    ):
        raise Problem(409, "draft_missing_or_stale")
    db.execute("UPDATE drafts SET submitted=? WHERE id=?", (timestamp(), revision))
    transition(db, case, actor, "IN_REVIEW", snapshot=revision)


def review(db, case, actor, data):
    if case["status"] != "IN_REVIEW" or case["snapshot"] != data.revision:
        raise Problem(409, "review_revision_conflict")
    row = db.execute("SELECT * FROM drafts WHERE id=?", (data.revision,)).fetchone()
    if row["author"] == actor:
        raise Problem(403, "self_review_forbidden")
    if data.decision == "approve" and row["evidence_version"] != case["evidence_version"]:
        raise Problem(409, "submitted_revision_stale")
    db.execute(
        "INSERT INTO reviews(draft,reviewer,decision,reason,at) VALUES (?,?,?,?,?)",
        (data.revision, actor, data.decision, data.reason, timestamp()),
    )
    if (
        data.decision == "request_changes"
        and not db.execute("SELECT 1 FROM members WHERE id=? AND active=1", (case["owner"],)).fetchone()
    ):
        db.execute("UPDATE cases SET owner=NULL WHERE id=?", (case["id"],))
        transition(db, case, actor, "NEW")
    else:
        state = "APPROVED" if data.decision == "approve" else "CHANGES_REQUESTED"
        transition(db, case, actor, state)


def details(db, case):
    result = summary(case)
    case_id = case["id"]
    result["match_count"] = db.execute(
        "SELECT count(*) FROM evidence WHERE case_id=? AND kind='correlated detection'", (case_id,)
    ).fetchone()[0]
    detection = db.execute(
        "SELECT fields FROM evidence WHERE case_id=? AND kind='correlated detection' ORDER BY at DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    result["latest_detection"] = json.loads(detection["fields"]) if detection else None
    outcome = {
        item["kind"]
        for item in db.execute("SELECT DISTINCT kind FROM evidence WHERE case_id=?", (case_id,))
    }
    result["observed_outcomes"] = sorted(outcome - {"correlated detection"})
    result["coverage"] = coverage(db)
    result["revision"] = revision(db, case_id)
    result["owner_name"] = None
    if case["owner"]:
        result["owner_name"] = db.execute(
            "SELECT name FROM members WHERE id=?", (case["owner"],)
        ).fetchone()[0]
    result["comments"] = [
        dict(row)
        for row in db.execute(
            """
        SELECT comments.id, members.name AS author, comments.body, comments.at FROM comments
        JOIN members ON comments.author=members.id WHERE case_id=? ORDER BY comments.id DESC LIMIT 50
        """,
            (case_id,),
        )
    ]
    result["timeline"] = [
        dict(row)
        for row in db.execute(
            "SELECT action,actor,at FROM audit WHERE target=? ORDER BY seq DESC LIMIT 50",
            (case_id,),
        )
    ]
    result["reviews"] = [
        dict(row)
        for row in db.execute(
            """
        SELECT reviews.*, members.name AS reviewer_name FROM reviews JOIN drafts ON reviews.draft=drafts.id
        JOIN members ON reviews.reviewer=members.id WHERE drafts.case_id=? ORDER BY reviews.id DESC LIMIT 30
        """,
            (case_id,),
        )
    ]
    return result


def coverage(db):
    status = dict(db.execute("SELECT * FROM monitor").fetchone())
    return {
        "state": status["state"],
        "last_success": status["success"],
        "window_start": status["window_start"],
        "window_end": status["window_end"],
        "warning": status["warning"],
        "dataset": "Wazuh alert indices",
        "limits": "Selected agents and eligible indexed SSH records only. "
        "Raw archives and unindexed activity are excluded. Missing observations cannot establish an outcome.",
    }


def revision(db, case_id):
    row = db.execute(
        "SELECT * FROM drafts WHERE case_id=? ORDER BY id DESC LIMIT 1", (case_id,)
    ).fetchone()
    return {**dict(row), "body": json.loads(row["body"])} if row else None
