"""Run a local fixture dashboard timing check with five HTTP clients."""

import json
import socket
import statistics
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import httpx
import uvicorn

from vigilance.api import create_app
from vigilance.cli import seed
from vigilance.monitor import ingest
from vigilance.store import Store, bootstrap


def run():
    with tempfile.TemporaryDirectory(prefix="vigilance-benchmark-") as tmp, socket.socket() as sock:
        store = Store(Path(tmp) / "bench.db")
        store.migrate()
        invite = bootstrap(store, "Benchmark fixture", "fixture")["invite"]
        seed(store)
        with store.transaction(write=True) as db:
            for i in range(97):
                item = {
                    "_index": "wazuh-alerts-4.x-fixture",
                    "_id": f"seed-benchmark-{i}",
                    "_source": {
                        "agent": {"id": f"{i % 4 + 1:03}"},
                        "timestamp": datetime.now(UTC).isoformat(),
                        "decoder": {"name": "sshd"},
                        "rule": {"id": "5712", "level": 10, "groups": ["sshd"]},
                    },
                }
                ingest(db, item, "fixture")
        sock.bind(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{sock.getsockname()[1]}/api/v1"
        config = uvicorn.Config(
            create_app(store.path, background=False), log_level="error", access_log=False
        )
        server = uvicorn.Server(config)
        runner = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        runner.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            response = httpx.post(f"{base}/join", json={"invite": invite, "name": "Benchmark"})
            response.raise_for_status()
            hdr = {"Authorization": "Bearer " + response.json()["session"]}
            barrier = threading.Barrier(5)

            def measure():
                with httpx.Client(base_url=base, headers=hdr, trust_env=False) as client:
                    barrier.wait(timeout=5)
                    samples = []
                    for _ in range(25):
                        start = time.perf_counter()
                        snapshot = client.get("/dashboard")
                        snapshot.raise_for_status()
                        samples.append((time.perf_counter() - start) * 1000)
                        endpoints = snapshot.json()["endpoints"]
                        assert (
                            len(endpoints) == 4
                            and sum(row["high"] + row["critical"] for row in endpoints) == 100
                        )
                    return samples

            with ThreadPoolExecutor(max_workers=5) as pool:
                samples = sorted(
                    value for batch in pool.map(lambda _: measure(), range(5)) for value in batch
                )
            print(
                json.dumps(
                    {
                        "requests": len(samples),
                        "active_cases": 100,
                        "clients": 5,
                        "p50_ms": round(statistics.median(samples), 2),
                        "p95_ms": round(samples[118], 2),
                    }
                )
            )
        finally:
            server.should_exit = True
            runner.join(10)


if __name__ == "__main__":
    run()
