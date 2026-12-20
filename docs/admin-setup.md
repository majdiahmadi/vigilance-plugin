# Core deployment

Review the pinned images and lockfiles. Core binds to host loopback. A team deployment uses an approved TLS reverse proxy that forwards to this listener. Protect authorization headers and invitation payloads from access logs.

## Fixture mode

```sh
docker compose -f deployment/compose.yaml up -d --build --wait
docker compose -f deployment/compose.yaml exec core vigilance-server bootstrap --name 'Fixture workspace' --mode fixture
docker compose -f deployment/compose.yaml exec core vigilance-server seed-fixtures
curl -fsS http://127.0.0.1:8000/readyz
```

Bootstrap prints a one-use, one-hour invitation in a trusted terminal. The seed creates four synthetic endpoints and three cases, including synthetic Critical. Keep fixture and live volumes separate.

## Live mode

Use a fresh project and volume with both Compose files. Supply the approved indexer HTTPS IP and port, matching trust material, and a dedicated account limited to alert index reads. Mount the indexer password, public CA and authorized inventory in `deployment/secrets/`. Permit reads by container UID 10001 and protect the directory from other host users. Export approved enrolled agent IDs and names as a JSON object. Agent 000 is excluded.

```sh
docker compose -f deployment/compose.yaml -f deployment/compose.live.yaml up -d --build --wait
docker compose -f deployment/compose.yaml -f deployment/compose.live.yaml exec core vigilance-server bootstrap --name 'Security team' --mode live
curl -fsS http://127.0.0.1:8001/readyz
```

The override sets project name `vigilance-live` and uses port 8001, so running the fixture project on port 8000 keeps both bindings and volumes separate. Join as admin. Run `vigilance agents` and select an enrolled agent, for example `vigilance endpoint select 001 --label 'Lab endpoint'`. Check state with `vigilance status`. Rotate credentials by replacing the protected file and recreating Core. See the [Wazuh 4.14.11 release](https://github.com/wazuh/wazuh/releases/tag/v4.14.11) and [official Docker guide](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html).

## Backup and recovery

Run `docker compose -f deployment/compose.yaml exec core vigilance-server backup /data/recovery.db`. Export that snapshot to protected off-host storage. Test recovery on a fresh volume with the snapshot as `vigilance.db`, owned by UID 10001. Never combine a snapshot with database sidecar files from a different state. Retain the previous image and backup before upgrades.
