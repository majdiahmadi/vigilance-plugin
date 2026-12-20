import argparse
import json
import os
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path

import uvicorn

from .api import FIXTURE_AGENTS
from .monitor import replay
from .store import Problem, Store, bootstrap


def seed(store):
    with store.transaction(write=True) as db:
        workspace = db.execute("SELECT mode FROM workspace").fetchone()
        if not workspace or workspace["mode"] != "fixture":
            raise ValueError("Fixture seeding requires an initialized fixture workspace")
        db.executemany(
            "INSERT OR IGNORE INTO endpoints VALUES (?,?,?,1)",
            [(key, name, name) for key, name in FIXTURE_AGENTS.items()],
        )
    now = datetime.now(UTC)
    hits = json.loads(files("vigilance").joinpath("fixtures.json").read_text(encoding="utf-8"))
    for number, hit in enumerate(hits):
        hit["_source"]["timestamp"] = (now - timedelta(minutes=12 - number)).isoformat()
    replay(store, hits)


def main():
    parser = argparse.ArgumentParser(prog="vigilance-server")
    parser.add_argument("--db", default=os.getenv("VIGILANCE_DB", "data/vigilance.db"))
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--bind", default="127.0.0.1")
    serve.add_argument("--port", default=8000, type=int)
    init = commands.add_parser("bootstrap")
    init.add_argument("--name", required=True)
    init.add_argument("--mode", choices=("fixture", "live"), required=True)
    commands.add_parser("seed-fixtures")
    backup = commands.add_parser("backup")
    backup.add_argument("destination", type=Path)
    prune = commands.add_parser(
        "prune-resolved", help="Preview case retention, or prune after a protected backup"
    )
    prune.add_argument("--days", type=int, required=True)
    prune.add_argument("--apply-with-backup", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    store = Store(Path(args.db))
    try:
        if args.command == "serve":
            os.environ["VIGILANCE_DB"] = args.db
            uvicorn.run(
                "vigilance.api:create_app",
                factory=True,
                host=args.bind,
                port=args.port,
                access_log=False,
                workers=1,
                proxy_headers=False,
                limit_concurrency=64,
                timeout_keep_alive=5,
            )
        else:
            store.migrate()
            if args.command == "bootstrap":
                if not 1 <= len(args.name.strip()) <= 96:
                    parser.error("Workspace name must contain 1–96 characters")
                print(bootstrap(store, args.name.strip(), args.mode)["invite"])
            elif args.command == "seed-fixtures":
                seed(store)
                print("Synthetic fixtures loaded")
            elif args.command == "prune-resolved":
                count = store.prune_resolved(args.days, args.apply_with_backup)
                operation = "purged" if args.apply_with_backup else "eligible_in_next_batch"
                print(json.dumps({operation: count, "batch_limit": 100}))
            else:
                store.backup(args.destination)
                print("Backup integrity check passed")
    except (Problem, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
