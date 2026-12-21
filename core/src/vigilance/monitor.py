import asyncio
import ipaddress
import json
import os
import re
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .store import Store, audit, identifier, timestamp

DETECTION_RULES = ("5712", "5719", "5720", "5763")
CONTEXT_OUTCOMES = {
    "5715": "observed success",
    "5710": "observed failure",
    "5716": "observed failure",
    "5718": "observed failure",
    "5760": "observed failure",
}
INVALID_ACCOUNT_RULES = ("5710", "5712")
FIXTURE_RULE = "100001"
POLICY = "wazuh-4.14.11-ssh/2"
INDEX = "wazuh-alerts-4.x-*"
FIELDS = [
    "timestamp",
    "id",
    "agent.id",
    "agent.name",
    "agent.ip",
    "rule.id",
    "rule.level",
    "rule.description",
    "rule.groups",
    "rule.mitre",
    "decoder.name",
    "location",
    "data.srcip",
    "data.srcuser",
    "data.dstuser",
]
PAGE_SIZE = 100


def utc(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include time zone")
    return parsed.astimezone(UTC).isoformat(timespec="milliseconds")


def labels(value):
    if not isinstance(value, str):
        return None
    value = "".join(c for c in value[:256] if c.isprintable())
    if re.search(r"(?i)password|bearer|secret|token|api[_ -]?key", value):
        return "[redacted]"
    return value or None


def principal(value):
    return value if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.@-]{1,64}", value) else None


def address(value):
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def normalize(hit, mode, context=False):
    src = hit["_source"]
    rule, agent = src["rule"], src["agent"]
    level, rule_id = rule["level"], str(rule["id"])
    if type(level) is not int or not 0 <= level <= 15:
        raise ValueError("Invalid Wazuh level")
    groups = rule.get("groups", [])
    decoder = src.get("decoder", {}).get("name")
    if decoder != "sshd" or "sshd" not in groups:
        return None
    if context:
        if rule_id not in CONTEXT_OUTCOMES:
            return None
        kind = CONTEXT_OUTCOMES[rule_id]
    else:
        allowlist = (*DETECTION_RULES, FIXTURE_RULE) if mode == "fixture" else DETECTION_RULES
        if rule_id not in allowlist or level < 10:
            return None
        kind = "correlated detection"
    dataset, document = hit["_index"], hit["_id"]
    if not re.fullmatch(r"wazuh-alerts-4\.x-[a-zA-Z0-9_.-]{1,160}", dataset):
        raise ValueError("Unexpected dataset")
    if not isinstance(document, str) or not 1 <= len(document) <= 512 or not document.isprintable():
        raise ValueError("Invalid document ID")
    data = src.get("data", {})
    mitre = rule.get("mitre", {})
    account_field = "srcuser" if rule_id in INVALID_ACCOUNT_RULES and data.get("srcuser") else "dstuser"
    account = principal(data.get(account_field))
    return {
        "dataset": dataset,
        "document": document,
        "at": utc(src["timestamp"]),
        "alert_id": principal(src.get("id")),
        "endpoint": principal(agent["id"]),
        "agent_name": labels(agent.get("name")),
        "endpoint_address": address(agent.get("ip")),
        "source_address": address(data.get("srcip")),
        "account": account,
        "account_field": f"data.{account_field}" if account else None,
        "rule_id": rule_id,
        "level": level,
        "description": labels(rule.get("description")),
        "groups": [label for item in groups[:16] if (label := principal(item))],
        "mitre": {
            key: [label for item in mitre.get(key, [])[:8] if (label := labels(item))]
            for key in ("id", "technique", "tactic")
        },
        "decoder": decoder,
        "location": labels(src.get("location")),
        "kind": kind,
        "protocol": "SSH",
        "mode": mode,
        "mapping": POLICY,
        "band": band(level) if not context else None,
    }


def band(level):
    return "Critical" if level >= 13 else "High"


def attach(db, case_id, event):
    cursor = db.execute(
        "INSERT OR IGNORE INTO evidence VALUES (?,?,?,?,?,?,?)",
        (
            identifier(),
            case_id,
            event["dataset"],
            event["document"],
            event["at"],
            event["kind"],
            json.dumps(event),
        ),
    )
    return cursor.rowcount == 1


def ingest(db, hit, mode, group_minutes=15):
    event = normalize(hit, mode)
    if (
        event is None
        or not db.execute(
            "SELECT 1 FROM endpoints WHERE id=? AND active=1", (event["endpoint"],)
        ).fetchone()
    ):
        return
    if db.execute(
        "SELECT 1 FROM evidence WHERE dataset=? AND document=? AND kind='correlated detection'",
        (event["dataset"], event["document"]),
    ).fetchone():
        return
    at = datetime.fromisoformat(event["at"])
    key = None
    group = None
    if event["source_address"] and event["account"]:
        key = json.dumps([event["source_address"], event["account"]])
        distance = timedelta(minutes=group_minutes)
        group = db.execute(
            """
            SELECT id FROM cases WHERE endpoint=? AND group_key=? AND last>=? AND first<=?
            AND status NOT IN ('APPROVED','RESOLVED') ORDER BY last DESC, id LIMIT 1
            """,
            (
                event["endpoint"],
                key,
                (at - distance).isoformat(timespec="milliseconds"),
                (at + distance).isoformat(timespec="milliseconds"),
            ),
        ).fetchone()
    case_id = group["id"] if group else identifier()
    if group is None:
        db.execute(
            "INSERT INTO cases(id,endpoint,group_key,first,last,level) VALUES (?,?,?,?,?,?)",
            (case_id, event["endpoint"], key, event["at"], event["at"], event["level"]),
        )
    else:
        db.execute(
            """
            UPDATE cases SET first=min(first,?), last=max(last,?), level=max(level,?),
            version=version+1, evidence_version=evidence_version+1 WHERE id=?
            """,
            (event["at"], event["at"], event["level"], case_id),
        )
    attach(db, case_id, event)
    audit(db, None, "evidence.detection_attached", case_id)


class SourceError(Exception):
    pass


class Indexer:
    def __init__(self, origin, approved_ip, user, password, ca_file, transport=None):
        url = urlsplit(origin)
        ip = ipaddress.ip_address(url.hostname or "")
        if (
            url.scheme != "https"
            or url.path not in ("", "/")
            or url.username is not None
            or url.query
            or url.fragment
            or ip != ipaddress.ip_address(approved_ip)
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
            or not url.port
        ):
            raise ValueError("Indexer requires an explicitly approved HTTPS IP and port")
        self.client = httpx.Client(
            base_url=origin,
            auth=(user, password),
            verify=ssl.create_default_context(cafile=ca_file),
            timeout=7,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    @classmethod
    def from_env(cls):
        if not os.getenv("VIGILANCE_INDEXER_URL"):
            return None
        return cls(
            os.environ["VIGILANCE_INDEXER_URL"],
            os.environ["VIGILANCE_INDEXER_APPROVED_IP"],
            os.environ["VIGILANCE_INDEXER_USER"],
            Path(os.environ["VIGILANCE_INDEXER_SECRET_FILE"]).read_text().strip(),
            os.environ["VIGILANCE_INDEXER_CA"],
        )

    def search(self, endpoints, start, end, after=None, linked=None):
        rule_ids = DETECTION_RULES if linked is None else tuple(CONTEXT_OUTCOMES)
        filters = [
            {"terms": {"agent.id": endpoints}},
            {"terms": {"rule.id": rule_ids}},
            {"term": {"decoder.name": "sshd"}},
            {"term": {"rule.groups": "sshd"}},
            {"range": {"timestamp": {"gte": start, "lte": end}}},
        ]
        if linked is None:
            filters.append({"range": {"rule.level": {"gte": 10, "lte": 15}}})
        else:
            source, account = linked
            filters.extend(
                [
                    {"term": {"data.srcip": source}},
                    {
                        "bool": {
                            "minimum_should_match": 1,
                            "should": [
                                {"term": {"data.dstuser": account}},
                                {
                                    "bool": {
                                        "filter": [
                                            {"terms": {"rule.id": INVALID_ACCOUNT_RULES}},
                                            {"term": {"data.srcuser": account}},
                                        ]
                                    }
                                },
                            ],
                        }
                    },
                ]
            )
        query = {
            "size": PAGE_SIZE,
            "track_total_hits": False,
            "_source": FIELDS,
            "sort": [{"timestamp": "asc"}, {"_index": "asc"}, {"id": "asc"}],
            "query": {"bool": {"filter": filters}},
        }
        if after is not None:
            query["search_after"] = after
        try:
            with self.client.stream("POST", f"/{INDEX}/_search", json=query) as response:
                if response.status_code in (401, 403):
                    raise SourceError("indexer_permission_denied")
                if response.status_code != 200:
                    raise SourceError("indexer_unavailable")
                raw = bytearray()
                for chunk in response.iter_bytes(chunk_size=65536):
                    raw.extend(chunk)
                    if len(raw) > 2 * 1024 * 1024:
                        raise SourceError("indexer_response_too_large")
            body = json.loads(raw)
            if body.get("timed_out") or body.get("_shards", {}).get("failed"):
                raise SourceError("indexer_partial_response")
            hits = body["hits"]["hits"]
            if not isinstance(hits, list) or len(hits) > PAGE_SIZE:
                raise SourceError("indexer_schema_mismatch")
            return hits
        except httpx.TimeoutException as exc:
            raise SourceError("indexer_timeout") from exc
        except httpx.ConnectError as exc:
            raise SourceError("indexer_connection_or_tls_error") from exc
        except httpx.HTTPError as exc:
            raise SourceError("indexer_unavailable") from exc
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise SourceError("indexer_schema_mismatch") from exc


def poll(store, indexer, now, group_minutes=15):
    with store.transaction() as db:
        workspace = db.execute("SELECT mode FROM workspace").fetchone()
        status = db.execute("SELECT * FROM monitor").fetchone()
        agents = [row["id"] for row in db.execute("SELECT id FROM endpoints WHERE active=1 ORDER BY id")]
    if workspace is None or workspace["mode"] != "live":
        return True
    if not agents or indexer is None:
        with store.transaction(write=True) as db:
            db.execute(
                "UPDATE monitor SET state=?", ("no_endpoints" if not agents else "not_configured",)
            )
        return True
    end = status["window_end"] if status["next_sort"] else now.isoformat(timespec="milliseconds")
    start_limit = now - timedelta(hours=1)
    success = datetime.fromisoformat(status["success"]) if status["success"] else start_limit
    start = (
        status["window_start"]
        if status["next_sort"]
        else max(start_limit, success - timedelta(minutes=2)).isoformat(timespec="milliseconds")
    )
    after = json.loads(status["next_sort"]) if status["next_sort"] else None
    warning = status["warning"] if after is not None else None
    if not after and success < start_limit:
        warning = "lookback_capped"
    try:
        for _ in range(4):
            hits = indexer.search(agents, start, end, after)
            try:
                sorts = [hit["sort"] for hit in hits]
                if (
                    any(len(item) != 3 or not item[2] for item in sorts)
                    or len({tuple(item) for item in sorts}) != len(sorts)
                    or (sorts and sorts[0] == after)
                ):
                    raise ValueError
            except (KeyError, ValueError, TypeError) as exc:
                raise SourceError("indexer_cursor_schema_mismatch") from exc
            after = sorts[-1] if len(hits) == PAGE_SIZE else None
            with store.transaction(write=True) as db:
                epoch = db.execute("SELECT scan_epoch FROM monitor").fetchone()[0]
                if epoch != status["scan_epoch"]:
                    return True
                for hit in hits:
                    try:
                        ingest(db, hit, "live", group_minutes)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        warning = "invalid_source_record"
                db.execute(
                    """
                    UPDATE monitor SET state=?, success=coalesce(?,success), window_start=?,
                    window_end=?, next_sort=?, warning=? WHERE id=1
                    """,
                    (
                        "backlog" if after else "connected",
                        None if after else end,
                        start,
                        end,
                        json.dumps(after) if after else None,
                        warning,
                    ),
                )
            if after is None:
                return True
        return True
    except SourceError as exc:
        with store.transaction(write=True) as db:
            db.execute("UPDATE monitor SET state=? WHERE id=1", (str(exc),))
        return False


async def monitor_loop(store: Store, indexer: Indexer | None, interval: int, group_minutes: int):
    delay = interval
    while True:
        healthy = await asyncio.to_thread(poll, store, indexer, datetime.now(UTC), group_minutes)
        delay = interval if healthy else min(delay * 2, 60)
        await asyncio.sleep(delay)


def invalidate_checkpoint(db):
    db.execute(
        """
        UPDATE monitor SET success=NULL, next_sort=NULL, window_start=NULL, window_end=NULL,
        state='not_checked', scan_epoch=scan_epoch+1 WHERE id=1
        """
    )


def replay(store, hits):
    accepted = 0
    with store.transaction(write=True) as db:
        workspace = db.execute("SELECT mode FROM workspace").fetchone()
        if not workspace or workspace["mode"] != "fixture":
            raise ValueError("Replay requires initialized fixture database")
        for hit in hits:
            ingest(db, hit, "fixture")
            accepted += 1
        db.execute("UPDATE monitor SET state='fixture', success=? WHERE id=1", (timestamp(),))
    return accepted
