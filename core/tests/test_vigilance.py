import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from importlib.resources import files

import httpx
import pytest
from fastapi.testclient import TestClient

from vigilance.api import create_app
from vigilance.cli import seed
from vigilance.monitor import Indexer, ingest, normalize, poll
from vigilance.store import Store, bootstrap


def bearer(data):
    return {"Authorization": "Bearer " + data["session"]}


def join(client, invite, name):
    return client.post("/api/v1/join", json={"invite": invite, "name": name})


def user(client, admin, role):
    response = client.post("/api/v1/invitations", headers=admin, json={"role": role})
    assert response.status_code == 200, response.text
    return bearer(join(client, response.json()["invite"], role).json())


@pytest.fixture
def workspace(tmp_path):
    store = Store(tmp_path / "test.db")
    app = create_app(store.path, background=False)
    with TestClient(app) as client:
        invitation = bootstrap(store, "Fixture team", "fixture")
        admin = bearer(join(client, invitation["invite"], "Admin").json())
        seed(store)
        yield client, store, admin


def fixture(index=0):
    return json.loads(files("vigilance").joinpath("fixtures.json").read_text(encoding="utf-8"))[index]


def hit(index=0, minutes=0):
    value = fixture(index)
    value["_source"]["timestamp"] = (datetime.now(UTC) + timedelta(minutes=minutes)).isoformat()
    return value


def test_setup_invite_roles_and_revocation(workspace):
    client, store, admin = workspace
    assert client.get("/readyz").json()["connector_ready"]
    with pytest.raises(Exception, match="already_initialized"):
        bootstrap(store, "Second workspace", "fixture")
    invite = client.post("/api/v1/invitations", headers=admin, json={"role": "analyst"}).json()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda name: join(client, invite["invite"], name), ("One", "Two")))
    assert sorted(response.status_code for response in results) == [200, 401]
    member = bearer(next(response.json() for response in results if response.status_code == 200))
    assert client.get("/api/v1/agents", headers=member).status_code == 403
    agent = bearer(client.post("/api/v1/agent-session", headers=member).json())
    assert client.post("/api/v1/invitations", headers=agent, json={"role": "admin"}).status_code == 403
    me = client.get("/api/v1/me", headers=member).json()
    assert client.post(f"/api/v1/members/{me['id']}/revoke", headers=admin).status_code == 200
    assert client.get("/api/v1/dashboard", headers=agent).status_code == 401
    assert client.get("/api/v1/dashboard", headers=member).status_code == 401


@pytest.mark.parametrize("failure", ["expired", "revoked", "bad_token"])
def test_reject_invites(workspace, failure):
    client, store, admin = workspace
    record = client.post("/api/v1/invitations", headers=admin, json={"role": "reviewer"}).json()
    if failure == "expired":
        with store.transaction(write=True) as db:
            db.execute("UPDATE invites SET expires=1 WHERE id=?", (record["id"],))
    elif failure == "revoked":
        assert (
            client.post(f"/api/v1/invitations/{record['id']}/revoke", headers=admin).status_code == 200
        )
    code = record["invite"] if failure != "bad_token" else "A" * 43
    assert join(client, code, "Reviewer").status_code == 401


def test_endpoint_limit_race_preserves_history(tmp_path):
    store = Store(tmp_path / "fifth.db")
    agents = {str(i): f"System {i}" for i in range(1, 6)}
    with TestClient(create_app(store.path, agents=agents, background=False)) as client:
        admin = bearer(join(client, bootstrap(store, "Team", "live")["invite"], "Admin").json())
        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(
                pool.map(
                    lambda i: client.post(
                        "/api/v1/endpoints", headers=admin, json={"id": i, "label": agents[i]}
                    ),
                    agents,
                )
            )
        assert sorted(response.status_code for response in results) == [200, 200, 200, 200, 409]
        endpoint = next(response.json()["id"] for response in results if response.status_code == 200)
        assert (
            client.patch(
                f"/api/v1/endpoints/{endpoint}", headers=admin, json={"label": "Renamed"}
            ).status_code
            == 200
        )
        assert client.delete(f"/api/v1/endpoints/{endpoint}", headers=admin).status_code == 200
        assert len(client.get("/api/v1/dashboard", headers=admin).json()["endpoints"]) == 3


def test_recovery_keeps_member_and_revokes_previous_sessions(workspace):
    client, _, admin = workspace
    original = user(client, admin, "analyst")
    identity = client.get("/api/v1/me", headers=original).json()
    agent = bearer(client.post("/api/v1/agent-session", headers=original).json())
    route = f"/api/v1/members/{identity['id']}/recover"
    assert client.post(route, headers=agent).status_code == 403
    recovery = client.post(route, headers=admin).json()
    replacement = bearer(join(client, recovery["invite"], "Same analyst").json())
    assert client.get("/api/v1/me", headers=replacement).json() == identity
    assert client.get("/api/v1/me", headers=original).status_code == 401
    assert client.get("/api/v1/me", headers=agent).status_code == 401


def test_grouping_coverage_and_restore(workspace, tmp_path):
    client, store, admin = workspace
    with store.transaction(write=True) as db:
        first = hit()
        ingest(db, first, "fixture")
        escalated = hit()
        escalated["_id"] = "fixture-escalation"
        escalated["_source"]["rule"]["level"] = 14
        ingest(db, escalated, "fixture")
        ingest(db, escalated, "fixture")
        late = hit(minutes=45)
        late["_id"] = "outside-grouping-window"
        ingest(db, late, "fixture")
    dash = client.get("/api/v1/dashboard", headers=admin).json()
    assert dash["mode"] == "fixture"
    assert dash["endpoints"][0]["high"] == dash["endpoints"][0]["critical"] == 1
    critical = dash["endpoints"][0]["cases"][0]
    response = client.get(f"/api/v1/cases/{critical['id']}", headers=admin).json()
    assert response["match_count"] == 2
    assert (
        response["latest_detection"]["source_address"]
        != response["latest_detection"]["endpoint_address"]
    )
    assert response["observed_outcomes"] == []
    assert "Raw archives" in response["coverage"]["limits"]
    restored = tmp_path / "restored.db"
    store.backup(restored)
    with TestClient(create_app(restored, background=False)) as restarted:
        assert restarted.get(f"/api/v1/cases/{critical['id']}", headers=admin).json() == response


@pytest.mark.parametrize(
    "mutation", ["unrelated", "low", "no_decoder", "fixture_as_live", "invalid_level"]
)
def test_filter_policy(mutation):
    value = hit(1 if mutation == "fixture_as_live" else 0)
    source = value["_source"]
    if mutation == "unrelated":
        source["rule"]["id"] = "5714"
    elif mutation == "low":
        source["rule"]["level"] = 4
    elif mutation == "no_decoder":
        source.pop("decoder")
    elif mutation == "invalid_level":
        source["rule"]["level"] = "critical"
        with pytest.raises(ValueError):
            normalize(value, "live")
        return
    assert normalize(value, "live") is None


def test_wazuh_414_invalid_account_preserves_provenance_and_groups(workspace):
    client, store, admin = workspace
    first = hit()
    first["_source"]["data"] = {"srcip": "192.0.2.11", "srcuser": "example-user"}
    first["_source"]["location"] = "journald"
    first["_id"] = "offline-decoder-invalid-user-one"
    repeat = hit()
    repeat["_source"]["data"] = first["_source"]["data"]
    repeat["_id"] = "offline-decoder-invalid-user-two"
    with store.transaction(write=True) as db:
        ingest(db, first, "fixture")
        ingest(db, repeat, "fixture")
        ingest(db, repeat, "fixture")
    endpoint = client.get("/api/v1/dashboard", headers=admin).json()["endpoints"][0]
    case_id = endpoint["cases"][0]["id"]
    response = client.get(f"/api/v1/cases/{case_id}/evidence", headers=admin).json()["items"]
    assert len(response) == 2
    assert {row["account"] for row in response} == {"example-user"}
    assert {row["account_field"] for row in response} == {"data.srcuser"}
    assert any(row["location"] == "journald" for row in response)


def test_context_only_attributes_verified_user_field():
    value = hit()
    value["_source"]["data"] = {"srcip": "192.0.2.11", "srcuser": "example-user"}
    value["_source"]["rule"].update(id="5710", level=5)
    assert normalize(value, "live") is None
    record = normalize(value, "live", context=True)
    assert record["account"] == "example-user"
    assert record["kind"] == "observed failure"
    value["_source"]["rule"].update(id="5715", level=3)
    record = normalize(value, "live", context=True)
    assert record["account"] is None
    assert record["kind"] == "observed success"


@pytest.mark.parametrize("revoke_owner", [False, True])
def test_independent_review_and_stale_citations(workspace, revoke_owner):
    client, _, admin = workspace
    analyst = user(client, admin, "analyst")
    reviewer = user(client, admin, "reviewer")
    case_id = client.get("/api/v1/cases", headers=analyst).json()["items"][0]["id"]
    route = f"/api/v1/cases/{case_id}"

    def current():
        return client.get(route, headers=analyst).json()["version"]

    def edit(action, headers=analyst, **options):
        return client.post(route + "/" + action, headers=headers, json={"version": current(), **options})

    assert edit("claim").status_code == 200
    cite = client.get(route + "/evidence", headers=analyst).json()["items"][0]["evidence_id"]
    valid = {
        "schema_version": "1",
        "case_id": case_id,
        "playbook_id": "ssh-bruteforce",
        "playbook_version": "1.0.0",
        "summary": "Alert correlation",
        "observations": [{"text": "Correlation observed", "kind": "observed", "evidence_ids": [cite]}],
        "assessment": {
            "disposition": "inconclusive",
            "reason": "Limited evidence",
            "limitations": ["Alert data only"],
            "evidence_ids": [cite],
        },
        "recommendations": [],
        "missing_information": ["Successful authentication evidence"],
    }
    agent = bearer(client.post("/api/v1/agent-session", headers=analyst).json())
    assert edit("submit", agent, revision=1).status_code == 403
    invalid = dict(valid)
    invalid["observations"] = [{"text": "Fabricated", "kind": "observed", "evidence_ids": ["a" * 32]}]
    response = client.put(route + "/draft", headers=agent, json={"version": current(), "draft": invalid})
    assert response.status_code == 422
    initial_version = current()
    saved = client.put(
        route + "/draft", headers=agent, json={"version": initial_version, "draft": valid}
    )
    revision = saved.json()["revision"]
    assert (
        client.put(
            route + "/draft", headers=agent, json={"version": initial_version, "draft": valid}
        ).status_code
        == 409
    )
    assert edit("submit", revision=revision).status_code == 200
    assert (
        edit("review", analyst, revision=revision, decision="approve", reason="Analyst").status_code
        == 403
    )
    if revoke_owner:
        member = client.get("/api/v1/me", headers=analyst).json()["id"]
        version = current()
        assert client.post(f"/api/v1/members/{member}/revoke", headers=admin).status_code == 200
        returned = client.post(
            route + "/review",
            headers=reviewer,
            json={
                "version": version,
                "revision": revision,
                "decision": "request_changes",
                "reason": "Reassign",
            },
        )
        assert returned.status_code == 200
        reopened = client.get(route, headers=reviewer).json()
        assert reopened["status"] == "NEW" and reopened["owner"] is None
        assert (
            client.post(
                route + "/claim", headers=reviewer, json={"version": reopened["version"]}
            ).status_code
            == 200
        )
        assert len(client.get(route + "/revisions", headers=reviewer).json()) == 1
        return
    assert (
        edit(
            "review", reviewer, revision=revision, decision="request_changes", reason="Clarify"
        ).status_code
        == 200
    )
    assert edit("claim").status_code == 200
    saved = client.put(route + "/draft", headers=agent, json={"version": current(), "draft": valid})
    next_rev = saved.json()["revision"]
    assert next_rev != revision
    assert edit("submit", revision=next_rev).status_code == 200
    assert (
        edit("review", reviewer, revision=next_rev, decision="approve", reason="Confirmed").status_code
        == 200
    )
    assert edit("resolve", reviewer, reason="Recorded decision").status_code == 200
    assert client.get(route, headers=reviewer).json()["status"] == "RESOLVED"
    assert client.post(route + "/comments", headers=reviewer, json={"text": "Closed"}).status_code == 409
    assert len(client.get(route + "/revisions", headers=reviewer).json()) == 2


def test_indexer_read_contract_and_error_preservation(tmp_path):
    store = Store(tmp_path / "live.db")
    store.migrate()
    bootstrap(store, "Lab", "live")
    with store.transaction(write=True) as db:
        db.execute("INSERT INTO endpoints VALUES ('001','First','First',1)")
    requests = []
    healthy = True
    now = datetime.now(UTC)

    def upstream(request):
        requests.append(request)
        if not healthy:
            return httpx.Response(403)
        source = hit()
        source["sort"] = [1, source["_index"], "fixture-high-1"]
        return httpx.Response(200, json={"hits": {"hits": [source]}})

    indexer = Indexer(
        "https://192.0.2.10:9200",
        "192.0.2.10",
        "reader",
        "dummy",
        None,
        transport=httpx.MockTransport(upstream),
    )
    assert poll(store, indexer, now)
    query = json.loads(requests[0].content)
    assert requests[0].method == "POST"
    assert requests[0].url.path.endswith("/_search")
    assert {"terms": {"agent.id": ["001"]}} in query["query"]["bool"]["filter"]
    assert {"range": {"rule.level": {"gte": 10, "lte": 15}}} in query["query"]["bool"]["filter"]
    assert "full_log" not in query["_source"]
    healthy = False
    assert not poll(store, indexer, now + timedelta(seconds=10))
    with store.transaction() as db:
        status = db.execute("SELECT * FROM monitor").fetchone()
        assert status["state"] == "indexer_permission_denied"
        assert status["success"] == now.isoformat(timespec="milliseconds")
        assert db.execute("SELECT count(*) FROM cases").fetchone()[0] == 1


@pytest.mark.parametrize(
    "origin", ["http://192.0.2.10:9200", "https://127.0.0.1:9200", "https://user@192.0.2.10:9200"]
)
def test_indexer_rejects_unsafe_origins(origin):
    with pytest.raises(ValueError):
        Indexer(origin, "192.0.2.10", "example", "dummy", None)


def test_errors_exclude_untrusted_inputs(workspace):
    client, _, admin = workspace
    marker = "sensitive-demo-text"
    result = client.post("/api/v1/join", json={"invite": marker, "name": marker})
    assert result.status_code == 422
    assert marker not in result.text
    assert client.post("/api/v1/join", content="a" * 32769).status_code == 413
    assert "secret" not in client.get("/api/v1/team", headers=admin).text


def test_retention_previews_and_backs_up_aged_resolved_cases(workspace, tmp_path):
    client, store, admin = workspace
    rows = client.get("/api/v1/cases", headers=admin).json()["items"]
    old_case, active = rows[0]["id"], rows[1]["id"]
    with store.transaction(write=True) as db:
        db.execute("UPDATE cases SET status='RESOLVED' WHERE id=?", (old_case,))
        db.executemany(
            "INSERT INTO audit(action,target,at) VALUES ('case.approved.resolved',?,?)",
            [(old_case, "2020-01-01T00:00:00.000+00:00"), (active, "2020-01-01T00:00:00.000+00:00")],
        )
    assert store.prune_resolved(90) == 1
    assert client.get(f"/api/v1/cases/{old_case}", headers=admin).status_code == 200
    backup = tmp_path / "before-retention.db"
    assert store.prune_resolved(90, backup) == 1
    assert client.get(f"/api/v1/cases/{old_case}", headers=admin).status_code == 404
    assert client.get(f"/api/v1/cases/{active}", headers=admin).status_code == 200
    with Store(backup).transaction() as db:
        assert (
            db.execute("SELECT count(*) FROM evidence WHERE case_id=?", (old_case,)).fetchone()[0] == 1
        )
    with store.transaction() as db:
        assert db.execute(
            "SELECT 1 FROM audit WHERE action='retention.case_purged' AND target=?", (old_case,)
        ).fetchone()
