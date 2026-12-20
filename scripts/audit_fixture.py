"""Run the two installed adapters against a local, disposable fixture workspace."""

import os
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from threading import Thread

import uvicorn
from vigilance.api import create_app
from vigilance.cli import seed
from vigilance.store import Store, bootstrap, identifier
from vigilance_client import SERVICE, ClientError, backend, call, save, vault_slot

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def serve(database):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(
            uvicorn.Config(
                create_app(database, background=False),
                access_log=False,
                log_level="error",
            )
        )
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            yield base
        finally:
            server.should_exit = True
            thread.join(10)
            assert not thread.is_alive()


def main():
    executable = shutil.which("vigilance")
    if not executable:
        raise RuntimeError("Install the candidate companion and put vigilance on PATH")
    vault = backend()
    unique = identifier()[:12]
    profiles = (f"audit-analyst-{unique}", f"audit-reviewer-{unique}")
    with tempfile.TemporaryDirectory(prefix="vigilance-audit-") as scratch:
        store = Store(Path(scratch) / "fixture.db")
        store.migrate()
        initial = bootstrap(store, "Vigilance Audit Fixtures", "fixture")
        seed(store)
        try:
            with serve(store.path) as base:
                admin = call(
                    base,
                    "POST",
                    "/join",
                    payload={"invite": initial["invite"], "name": "Fixture Admin"},
                )["session"]
                humans = []
                for role, profile in zip(
                    ("analyst", "reviewer"), profiles, strict=True
                ):
                    invite = call(base, "POST", "/invitations", admin, {"role": role})
                    human = call(
                        base,
                        "POST",
                        "/join",
                        payload={"invite": invite["invite"], "name": role},
                    )["session"]
                    agent = call(base, "POST", "/agent-session", human)["session"]
                    save(vault, profile, "human", base, human)
                    save(vault, profile, "agent", base, agent)
                    humans.append(human)
                analyst, reviewer = humans
                env = os.environ | {
                    "VIGILANCE_AUDIT_CLIENT": executable,
                    "VIGILANCE_AUDIT_ANALYST": profiles[0],
                    "VIGILANCE_AUDIT_REVIEWER": profiles[1],
                }
                subprocess.run(
                    ["node", "plugins/test/authenticated.audit.mjs"],
                    cwd=ROOT,
                    env=env,
                    check=True,
                )
                case_id = call(base, "GET", "/dashboard", analyst)["endpoints"][1][
                    "cases"
                ][0]["id"]
                case = f"/cases/{case_id}"

                def change(person, route, **fields):
                    current = call(base, "GET", case, person)
                    return call(
                        base,
                        "POST",
                        case + route,
                        person,
                        {"version": current["version"], **fields},
                    )

                original = call(base, "GET", case, analyst)["revision"]["id"]
                change(analyst, "/submit", revision=original)
                try:
                    change(
                        analyst,
                        "/review",
                        revision=original,
                        decision="approve",
                        reason="Negative test",
                    )
                except ClientError as error:
                    assert str(error) == "permission_denied"
                else:
                    raise AssertionError("Analyst was allowed to approve")
                call(
                    base,
                    "POST",
                    case + "/comments",
                    reviewer,
                    {"text": "Synthetic audit comment"},
                )
                assert (
                    call(base, "GET", case, analyst)["comments"][0]["body"]
                    == "Synthetic audit comment"
                )
                change(
                    reviewer,
                    "/review",
                    revision=original,
                    decision="request_changes",
                    reason="Clarify scope",
                )
                change(analyst, "/claim")
                current = call(base, "GET", case, analyst)
                draft = current["revision"]["body"]
                draft["summary"] = "Revised synthetic SSH investigation"
                revision = call(
                    base,
                    "PUT",
                    case + "/draft",
                    analyst,
                    {"version": current["version"], "draft": draft},
                )["revision"]
                assert revision != original
                change(analyst, "/submit", revision=revision)
                change(
                    reviewer,
                    "/review",
                    revision=revision,
                    decision="approve",
                    reason="Checked citations",
                )
                change(reviewer, "/resolve", reason="Synthetic audit complete")
                print(
                    "Two authenticated roles completed comment, submit, return, resubmit, approve and resolve."
                )

            with serve(store.path) as restarted:
                result = call(restarted, "GET", case, reviewer)
                assert result["status"] == "RESOLVED"
                assert result["comments"][0]["body"] == "Synthetic audit comment"
                assert len(result["reviews"]) == 3
                assert len(call(restarted, "GET", case + "/revisions", analyst)) == 2
                print(
                    "Core restart preserved two submitted revisions, three decisions and the shared comment."
                )
        finally:
            for profile in profiles:
                for scope in ("agent", "human"):
                    slot = vault_slot(profile, scope)
                    if vault.get_password(SERVICE, slot):
                        vault.delete_password(SERVICE, slot)


if __name__ == "__main__":
    main()
