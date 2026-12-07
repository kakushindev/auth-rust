#!/usr/bin/env python3
"""M8 write differential: the same write requests against reference, second
reference (noise floor) and candidate, comparing the responses *and* every
row the request changed (capture.sql's m8cap.changes), case by case and in
order. Writes change state, so cases run sequentially and identically on
every stack.

Normalization is narrow:
- A UUID or 32-hex value is replaced by a placeholder only when it is fresh:
  absent from that stack's database when the suite started (its pg_dump).
  Placeholders are numbered per stack in order of first appearance over the
  whole run, so a value created in one case and referenced in a later one
  keeps its number. A wrong reference to a fixture row is therefore a
  literal mismatch, and to another created row a number mismatch.
- Timestamps at or after the case's start become `<now>`. Older ones (the
  fixture's) stay literal.
- Token cases separately check the generated key and request-relative expiry
  against the fixture's tenant settings. Token keys stay out of reports.
- `bytea` task messages become `<bytea>`: they embed a random message id and
  timestamp, and tests/events/check_enqueue.py checks them byte for byte.

Standard library only; the databases are read through `docker exec psql`.
"""

import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import pickletools
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROJECT = os.getenv("API_PROJECT", "ak-api")
STACKS = {
    "ref": (f"http://127.0.0.1:{os.getenv('API_REF_HTTP', '29000')}", f"{PROJECT}-ref-db-1"),
    "ref2": (f"http://127.0.0.1:{os.getenv('API_REF2_HTTP', '29200')}", f"{PROJECT}-ref2-db-1"),
    "cand": (f"http://127.0.0.1:{os.getenv('API_CAND_HTTP', '29100')}", f"{PROJECT}-cand-db-1"),
}
HOST = "authentik.test"
TRACE = "x-authentik-rs"
ADMIN = "m7-akadmin"
# Per-request values: compared for presence only.
NORMALIZED_HEADERS = {"date", "x-authentik-id", "x-request-id"}
IGNORED_HEADERS = {"server", TRACE}

UNUSABLE_RE = re.compile(r"![A-Za-z0-9]{40}")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}\b", re.I)
TS_RE = re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d(?::?\d\d)?)\b")
BYTEA_RE = re.compile(r"^\\x[0-9a-f]*$")


class Psql:
    """One long-lived `psql` per database: a `docker exec` per query costs
    about 90 ms, a query on an open session about 4 ms."""

    END = "__m8end__"

    def __init__(self, container):
        self.proc = subprocess.Popen(
            ["docker", "exec", "-i", container, "psql", "-U", "authentik", "-d", "authentik", "-At", "-q", "-v", "ON_ERROR_STOP=1"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
        )

    def query(self, sql):
        self.proc.stdin.write(sql + f"\n\\echo {self.END}\n")
        self.proc.stdin.flush()
        out = []
        while True:
            line = self.proc.stdout.readline()
            if not line:
                sys.exit(f"psql exited ({self.proc.wait()}) on: {sql}")
            if line.rstrip("\n") == self.END:
                return "\n".join(out)
            out.append(line.rstrip("\n"))


SESSIONS = {}


def psql(container, sql):
    if container not in SESSIONS:
        SESSIONS[container] = Psql(container)
    return SESSIONS[container].query(sql)


def preexisting(container):
    """Every UUID-like literal in the stack's data before the suite."""
    dump = subprocess.run(
        ["docker", "exec", container, "pg_dump", "-U", "authentik", "-d", "authentik", "--data-only", "-n", "public"],
        capture_output=True, text=True, check=True,
    ).stdout
    return {m.group(0).lower().replace("-", "") for m in UUID_RE.finditer(dump)}


# Writers that run beside the request, not because of it: the embedded
# outpost's state heartbeat, and the reference's Go server polling the
# brands API over IPC (COMPATIBILITY_REPORT, "Brand TLS polling"). When
# that poll fails, Django records a `system_exception` event with its
# dispatch task and log, on the references only.
BACKGROUND = [("django_postgres_cache_cacheentry", "goauthentik.io/outposts/state/")]
WEBSOCKET_MEMBERSHIPS = "django_channels_postgres_groupchannel"
IPC_AGENT = "goauthentik.io/ipc/"


def encode_long(n):
    """`pickle.encode_long`: little-endian two's complement, minimal."""
    return n.to_bytes((n.bit_length() + 8) // 8, "little", signed=True)


def background_rows(changes, ipc_events, ipc_tasks):
    """Indexes of `changes` that no case request wrote."""
    out = set()
    for i, c in enumerate(changes):
        row = c["new"] or c["old"] or {}
        if any(c["tbl"] == t and prefix in str(row.get("cache_key", "")) for t, prefix in BACKGROUND):
            out.add(i)
        # WebSocket connect/disconnect updates membership independently of
        # REST writes. Keep the messages produced by REST group_send calls.
        if c["tbl"] == WEBSOCKET_MEMBERSHIPS and c["op"] in {"INSERT", "DELETE"}:
            out.add(i)
    for i, c in enumerate(changes):
        row = c["new"] or {}
        http = ((row.get("context") or {}).get("http_request") or {}) if c["tbl"] == "authentik_events_event" else {}
        if str(http.get("user_agent", "")).startswith(IPC_AGENT):
            out.add(i)
            ipc_events.add(encode_long(uuid.UUID(row["event_uuid"]).int))
    # `event_trigger_dispatch(event_uuid)`: the pickled UUID's `int`.
    # The event, task and task log may land in separate capture windows.
    for i, c in enumerate(changes):
        row = c["new"] or c["old"] or {}
        if (c["tbl"] != "authentik_tasks_task"
                or row.get("actor_name") != "authentik.events.tasks.event_trigger_dispatch"
                or not str(row.get("message", "")).startswith("\\x")):
            continue
        message = bytes.fromhex(row["message"][2:])
        if any(event in message for event in ipc_events):
            out.add(i)
            ipc_tasks.add(row["message_id"])
    for i, c in enumerate(changes):
        row = c["new"] or c["old"] or {}
        if c["tbl"] == "authentik_tasks_tasklog" and row.get("task_id") in ipc_tasks:
            out.add(i)
    return out


def pickle_ops(hexstr):
    """A dramatiq message's pickle as its opcodes (`pickletools.genops`
    reads it without running it). 128-bit integers become `uuid:<text>`
    so fresh ids get placeholders, epoch milliseconds become `<ms>`, and
    `FRAME` lengths are dropped; everything else is compared as written."""
    out = []
    try:
        for op, arg, _ in pickletools.genops(bytes.fromhex(hexstr[2:])):
            if op.name == "FRAME":
                continue
            if isinstance(arg, int) and 64 < arg.bit_length() <= 128:
                arg = f"uuid:{uuid.UUID(int=arg)}"
            elif isinstance(arg, int) and 1_500_000_000_000 < arg < 3_000_000_000_000:
                arg = "<ms>"
            elif isinstance(arg, bytes):
                arg = arg.hex()
            out.append([op.name, arg])
    except Exception as err:  # noqa: BLE001
        return f"<unreadable pickle: {err}>"
    return out


def take_changes(container, background):
    rows = psql(container, (
        "WITH d AS (DELETE FROM m8cap.changes RETURNING *) "
        "SELECT coalesce(json_agg(json_build_object('tbl', tbl, 'op', op, 'old', old, 'new', new) ORDER BY id), '[]') FROM d;"
    ))
    changes = json.loads(rows.strip() or "[]")
    skip = background_rows(changes, *background)
    kept = [c for i, c in enumerate(changes) if i not in skip]
    for c in kept:
        for side in ("old", "new"):
            row = c[side]
            if c["tbl"] == "authentik_tasks_task" and row and str(row.get("message", "")).startswith("\\x"):
                row["message"] = pickle_ops(row["message"])
    return kept


def request(base, method, path, token, body, content_type, *, authorization=None):
    data = None
    headers = {"Accept": "application/json", "Host": HOST}
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers["Content-Type"] = content_type
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    if authorization:
        req.add_header("Authorization", authorization)
    elif token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        resp = urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as err:
        resp = err
    raw = resp.read()
    headers = {}
    for k, v in resp.headers.items():
        headers.setdefault(k.lower(), []).append(v)
    try:
        payload = json.loads(raw) if raw else None
    except ValueError:
        payload = raw.decode("utf-8", "replace")
    return resp.status, headers, payload


class Normalizer:
    def __init__(self, known):
        self.known = known
        self.names = {}
        self.begin_case(0)

    def begin_case(self, index):
        self.case = index
        self.next_id = 0

    def placeholder(self, value):
        key = value.lower().replace("-", "")
        if key in self.known:
            return value
        if key not in self.names:
            self.names[key] = f"<id{self.case}.{self.next_id}>"
            self.next_id += 1
        return self.names[key]

    def text(self, s, since):
        if BYTEA_RE.match(s):
            return "<bytea>"
        def ts(m):
            text = m.group(0).replace(" ", "T").replace("Z", "+00:00")
            if re.search(r"[+-]\d\d$", text):
                text += ":00"
            try:
                when = datetime.datetime.fromisoformat(text)
            except ValueError:
                return m.group(0)
            return "<now>" if when.timestamp() >= since else m.group(0)

        s = TS_RE.sub(ts, s)
        return UUID_RE.sub(lambda m: self.placeholder(m.group(0)), s)

    def walk(self, value, since):
        if isinstance(value, dict):
            out = {self.text(k, since): self.walk(v, since) for k, v in value.items()}
            # `GroupSerializer.num_pk` is the first five digits of a fresh
            # group's `uuid.int`: it follows the pk's placeholder.
            pk = value.get("pk")
            if isinstance(pk, str) and UUID_RE.fullmatch(pk) and isinstance(value.get("num_pk"), int):
                fresh = self.placeholder(pk) != pk
                if fresh and value["num_pk"] == int(str(uuid.UUID(pk).int)[:5]):
                    out["num_pk"] = f"<num_pk {self.placeholder(pk)}>"
            return out
        if isinstance(value, list):
            return [self.walk(v, since) for v in value]
        if isinstance(value, LiteralValue):
            return str(value)
        if isinstance(value, str):
            return self.text(value, since)
        return value


TOKEN_PATH = "/api/v3/core/tokens/"
TOKEN_TABLE = "authentik_core_token"
TOKEN_WRITES = {
    "POST": (201, "INSERT", "model_created"),
    "PATCH": (200, "UPDATE", "model_updated"),
    "DELETE": (204, "DELETE", "model_deleted"),
}


class LiteralValue(str):
    """Keep contract fields out of the generic UUID and timestamp rules."""


def token_defaults(container):
    """All three API stacks start from the same public-tenant snapshot."""
    length, duration = json.loads(psql(container, (
        "SELECT json_build_array(default_token_length, default_token_duration) "
        "FROM authentik_tenants_tenant WHERE schema_name = 'public';"
    )))
    # Pinned upstream's timedelta_from_string uses float timedelta kwargs.
    units = {"microseconds", "milliseconds", "seconds", "minutes", "hours", "days", "weeks"}
    parts = (part.split("=") for part in duration.split(";"))
    kwargs = {unit.lower(): float(value) for unit, value in parts if unit.lower() in units}
    if not kwargs:
        sys.exit("token differential: public tenant has no default token duration")
    return length, datetime.timedelta(**kwargs)


def token_fixture_hashes(container):
    # Exclude reused fixture credentials without reading their plaintext.
    rows = psql(container, "SELECT encode(sha256(convert_to(key, 'UTF8')), 'hex') FROM authentik_core_token;")
    return set(rows.splitlines())


def token_clock(container):
    return datetime.datetime.fromisoformat(psql(container, "SELECT clock_timestamp()::text;"))


class TokenNormalizer:
    """TokenSerializer and Token defaults at upstream 0936c5b0ce31.

    Only a successful API-token insert can introduce a random-key alias.
    Updates and deletes must preserve the same row's key. An API-token write
    recomputes expiry as now + tenant duration, even with expiring=false.
    """

    def __init__(self, normalizer, length, duration, fixture_hashes, report_secret):
        self.normalizer = normalizer
        self.key_pattern = re.compile(rf"[A-Za-z0-9]{{{length}}}")
        self.duration = duration
        self.fixture_hashes = fixture_hashes
        self.report_secret = report_secret
        self.keys = {}
        self.expiries = {}

    def protected_key(self, value):
        # A per-run MAC preserves comparisons for unexpected keys without
        # publishing their values or a reusable fingerprint.
        encoded = json.dumps(value, sort_keys=True).encode()
        return f"<redacted token key {hmac.digest(self.report_secret, encoded, 'sha256').hex()}>"

    def written_expiry(self, raw, previous, start, end):
        try:
            expiry = datetime.datetime.fromisoformat(raw)
            written = expiry - self.duration
        except (ValueError, OverflowError):
            return None
        if start <= written <= end and (previous is None or expiry > previous[1]):
            return expiry.astimezone(datetime.timezone.utc)
        return None

    def outcome(self, method, identifier, response, changes, start, end, since):
        status, _, payload = response
        ok, operation, action = TOKEN_WRITES[method]
        target = None
        target_expiry = None
        secrets = {key: self.protected_key(key) for key in self.keys.values()}
        if isinstance(payload, dict) and "key" in payload:
            key = payload["key"]
            payload["key"] = self.protected_key(key)
            if isinstance(key, str) and key:
                secrets[key] = payload["key"]

        for change in changes:
            if change["tbl"] != TOKEN_TABLE:
                continue
            old, new = change["old"], change["new"]
            row = new or old
            expected = (status == ok and change["op"] == operation
                        and row["identifier"] == identifier and row["intent"] == "api")
            pk = row["token_uuid"]
            for entry in (old, new):
                if entry is None:
                    continue
                key = entry["key"]
                if (expected and operation == "INSERT" and old is None and pk not in self.keys
                        and self.key_pattern.fullmatch(key) and key not in self.keys.values()
                        and hashlib.sha256(key.encode()).hexdigest() not in self.fixture_hashes):
                    self.keys[pk] = key
                label = secrets.get(key) or self.protected_key(key)
                if key:
                    secrets[key] = label
                if self.keys.get(entry["token_uuid"]) == key:
                    # The token_uuid retains its usual cross-stack UUID alias.
                    label = f"<generated token key for {self.normalizer.placeholder(entry['token_uuid'])}>"
                entry["key"] = label

            previous = self.expiries.get(pk)
            unchanged = previous is not None and old is not None and old["expires"] == previous[0]
            if old and isinstance(old["expires"], str):
                old["expires"] = "<token expiry>" if unchanged else LiteralValue(old["expires"])
            expiry = None
            if new and isinstance(new["expires"], str):
                raw_expiry = new["expires"]
                if expected:
                    expiry = self.written_expiry(raw_expiry, previous, start, end)
                if expiry is not None:
                    self.expiries[pk] = (raw_expiry, expiry)
                new["expires"] = "<token expiry>" if expiry is not None else LiteralValue(raw_expiry)
            if expected:
                target = row
                target_expiry = previous[1] if operation == "DELETE" and unchanged else expiry

        if isinstance(payload, dict) and isinstance(payload.get("expires"), str):
            expiry = payload["expires"]
            if (target_expiry is not None and payload.get("pk") == target["token_uuid"]
                    and expiry == target_expiry.isoformat().replace("+00:00", "Z")):
                payload["expires"] = "<token expiry>"
            else:
                payload["expires"] = LiteralValue(expiry)

        for change in changes:
            if change["tbl"] != "authentik_events_event":
                continue
            event = change["new"] or {}
            model = (event.get("context") or {}).get("model")
            if not isinstance(model, dict) or (model.get("app"), model.get("model_name")) != ("authentik_core", "token"):
                continue
            name = model.get("name")
            if not isinstance(name, str):
                continue
            if (target_expiry is not None and target["expiring"] is True and event.get("action") == action
                    and model.get("pk") == target["token_uuid"].replace("-", "")
                    and name == f"{identifier} (expires={target_expiry})"):
                model["name"] = f"{identifier} (expires=<token expiry>)"
            else:
                model["name"] = LiteralValue(name)

        # Also redact unexpected copies of captured keys in response text,
        # headers or audit context. Keep unrelated fields on the usual walk.
        def redact(value):
            if isinstance(value, dict):
                return {redact(k): redact(v) for k, v in value.items()}
            if isinstance(value, list):
                return [redact(item) for item in value]
            if isinstance(value, str):
                if value in secrets:
                    return secrets[value]
                for key, label in secrets.items():
                    if len(key) >= 16:
                        value = type(value)(value.replace(key, label))
            return value

        return self.normalizer.walk(redact(response), since), self.normalizer.walk(redact(changes), since)


def resolve(base, path):
    """`{role:NAME}`, `{notification:BODY}` → that row's pk on this stack."""

    def one(m):
        kind, name = m.group(1), m.group(2)
        if kind == "app":
            # The list caches allowed applications by user and page, so a
            # filtered list can still return the application from a prior lookup.
            path = f"/api/v3/core/applications/{urllib.parse.quote(name, safe='')}/"
            status, _, body = request(base, "GET", path, ADMIN, None, None)
            if status == 404:
                return "00000000-0000-4000-8000-000000000000"
            assert status == 200 and body["slug"] == name, (name, status)
            return str(body["pk"])
        lookup = {
            "role": "/api/v3/rbac/roles/?name=",
            "notification": "/api/v3/events/notifications/?body=",
            "initial": "/api/v3/rbac/initial_permissions/?name=",
            "entitlement": "/api/v3/core/application_entitlements/?name=",
            "user": "/api/v3/core/users/?username=",
            "group": "/api/v3/core/groups/?name=",
            "rule": "/api/v3/events/rules/?name=",
            "transport": "/api/v3/events/transports/?name=",
            "mapping": "/api/v3/propertymappings/notification/?name=",
            "brand": "/api/v3/core/brands/?domain=",
            "flow": "/api/v3/flows/instances/?slug=",
            "cert": "/api/v3/crypto/certificatekeypairs/?name=",
        }[kind]
        _, _, body = request(base, "GET", lookup + urllib.parse.quote(name), ADMIN, None, None)
        results = body["results"]
        if not results:
            return "00000000-0000-4000-8000-000000000000"
        # Entitlements and brands serialize their key as `pbm_uuid` and
        # `brand_uuid`, not `pk`.
        return str(next(results[0][k] for k in ("pk", "pbm_uuid", "brand_uuid") if k in results[0]))

    return re.sub(PLACEHOLDER, one, path)


PLACEHOLDER = r"\{(\w+):([^}]+)\}"
PLACEHOLDER_RE = re.compile(PLACEHOLDER.encode())


def resolve_body(base, body):
    """`resolve` on every string of a JSON body, and on a raw body's text
    (raw bodies carry JSON that `json.dumps` cannot write, such as repeated
    keys; a placeholder never starts with a quote, so JSON objects in them
    are left alone). A raw body without placeholders is sent byte for byte,
    so invalid UTF-8 cases stay as written."""
    if isinstance(body, bytes):
        if not PLACEHOLDER_RE.search(body):
            return body
        return resolve(base, body.decode()).encode()
    if isinstance(body, dict):
        return {k: resolve_body(base, v) for k, v in body.items()}
    if isinstance(body, list):
        return [resolve_body(base, v) for v in body]
    if isinstance(body, str):
        return resolve(base, body)
    return body


import urllib.parse  # noqa: E402

JSON = "application/json"


def groups():
    """Self-contained case groups, in run order: each needs only the fixture
    and its own earlier cases, so `--only` can run any of them alone."""
    return {
        "roles": role_cases(),
        "notifications": notification_cases(),
        "initial_permissions": initial_permission_cases(),
        "entitlements": entitlement_cases(),
        "rules": rule_cases(),
        "transports": transport_cases(),
        "brands": brand_cases(),
        "groups": group_cases(),
        "group_relations": group_relation_cases(),
        "tokens": token_cases(),
        "users": user_cases(),
        "certificates": certificate_cases(),
        "oauth2_codes": oauth2_code_cases() + prod_code_cases(),
    }


CERTIFICATE_RUST_CASES = {
    "cert create public RSA": (201, "crypto_certificatekeypairs_create"),
    "cert create duplicate name": (400, "crypto_certificatekeypairs_create"),
    "cert create missing PEM": (400, "crypto_certificatekeypairs_create"),
    "cert create anonymous": (403, "crypto_certificatekeypairs_create"),
    "cert create forbidden": (403, "crypto_certificatekeypairs_create"),
    "cert patch anonymous": (403, "crypto_certificatekeypairs_update"),
    "cert patch forbidden": (403, "crypto_certificatekeypairs_update"),
    "cert patch with view only": (403, "crypto_certificatekeypairs_update"),
    "cert patch filtered": (404, "crypto_certificatekeypairs_update"),
    "cert patch duplicate name": (400, "crypto_certificatekeypairs_update"),
    "cert patch blank name": (400, "crypto_certificatekeypairs_update"),
    "cert patch public RSA name": (200, "crypto_certificatekeypairs_update"),
    "cert patch restores RSA metadata": (200, "crypto_certificatekeypairs_update"),
    "cert view by object grant": (200, "crypto_certificatekeypairs"),
    "cert delete with view only": (403, "crypto_certificatekeypairs_destroy"),
    "cert delete filtered": (404, "crypto_certificatekeypairs_destroy"),
    "cert delete unreferenced": (204, "crypto_certificatekeypairs_destroy"),
    "cert delete missing": (404, "crypto_certificatekeypairs_destroy"),
    "cert delete uploaded RSA": (204, "crypto_certificatekeypairs_destroy"),
}
CERTIFICATE_OUTPOST_PATCH = "cert patch LDAP outpost reference"
CERTIFICATE_LEGACY_PATCH = "cert patch stored invalid signature parameters"
CERTIFICATE_DJANGO_CASES = {
    "cert create invalid PEM": 400,
    "cert create extra DER element": 400,
    "cert create invalid explicit key": 400,
    "cert put public RSA": 200,
    "cert patch PEM": 200,
    "cert patch explicit empty key": 200,
    "cert patch with stored key": 200,
    "cert patch public non-RSA": 200,
    "cert patch brand reference": 200,
    CERTIFICATE_OUTPOST_PATCH: 200,
    CERTIFICATE_LEGACY_PATCH: 200,
    "cert delete referenced": 204,
}
PUBLIC_RSA_FIXTURE = "<public RSA certificate fixture>"
RSA_FIXTURE_EXTRA_ELEMENT = "<public RSA certificate with an extra DER element>"
RSA_FIXTURE_INVALID_PARAMETERS = "<public RSA certificate with invalid signature parameters>"
CERTIFICATE_PATH = "/api/v3/crypto/certificatekeypairs/"
CERTIFICATE_OUTPOST_FIXTURE_PK = "fe710000-0000-4000-8000-000000000001"
CERTIFICATE_LEGACY_FIXTURE_PK = "fe710000-0000-4000-8000-000000000002"
CERTIFICATE_RENAMED = "m8-public-rsa renamed é"


def public_rsa_pem(db, fixture):
    pem = json.loads(psql(db, """
        SELECT to_json(certificate_data) FROM authentik_crypto_certificatekeypair
        WHERE name = 'm7-cert-rsa';
    """))
    if fixture == PUBLIC_RSA_FIXTURE:
        return pem
    der = base64.b64decode("".join(pem.strip().splitlines()[1:-1]), validate=True)
    if fixture == RSA_FIXTURE_INVALID_PARAMETERS:
        signature = bytes.fromhex("06092a864886f70d01010b0500")
        assert der.count(signature) == 2, "fixture must use SHA-256 RSA with NULL parameters"
        der = der.replace(signature, signature[:-2] + b"\x04\x00")
    else:
        # Keep the frame valid and add a fourth element inside the outer sequence.
        assert der[0] == 0x30 and der[1] >= 0x81, "expected long-form certificate length"
        width = der[1] & 0x7f
        length = int.from_bytes(der[2:2 + width], "big")
        assert len(der) == 2 + width + length
        der = der[:2] + (length + 2).to_bytes(width, "big") + der[2 + width:] + b"\x05\x00"
    payload = base64.b64encode(der).decode("ascii")
    lines = [payload[i:i + 64] for i in range(0, len(payload), 64)]
    return "\n".join(["-----BEGIN CERTIFICATE-----", *lines, "-----END CERTIFICATE-----"])


def normalize_certificate_outcome(payload, changes, recorded, since, report_secret):
    def preserve(row):
        if isinstance(row, dict) and isinstance(row.get("cert_expiry"), str):
            row["cert_expiry"] = LiteralValue(row["cert_expiry"])

    preserve(payload)
    for change in changes:
        if change["tbl"] != "authentik_crypto_certificatekeypair":
            continue
        for side in ("old", "new"):
            row = change[side]
            if row is None:
                continue
            preserve(row)
            if row["key_data"]:
                key = hmac.digest(report_secret, row["key_data"].encode(), "sha256").hex()
                row["key_data"] = LiteralValue(f"<redacted certificate key {key}>")
            for field in ("created", "last_updated"):
                value = row[field]
                if not isinstance(value, str):
                    continue
                key = row["kp_uuid"], field
                generated = side == "new" and (
                    change["op"] == "INSERT" or (change["op"] == "UPDATE" and field == "last_updated")
                )
                if generated and datetime.datetime.fromisoformat(value).timestamp() >= since:
                    recorded[key] = value
                row[field] = LiteralValue("<now>" if recorded.get(key) == value else value)


def certificate_patch_invariants(changes, keep_metadata=False):
    rows = [c for c in changes if c["tbl"] == "authentik_crypto_certificatekeypair"]
    if len(rows) != 1 or rows[0]["op"] != "UPDATE":
        return ["expected one certificate UPDATE"]
    old, new = rows[0]["old"], rows[0]["new"]
    errors = []
    fields = ["created", "kp_uuid", "managed", "certificate_data", "key_data", "kid"]
    if keep_metadata:
        fields.extend(("key_type", "cert_subject", "cert_expiry", "fingerprint_sha1", "fingerprint_sha256"))
    for field in fields:
        if old[field] != new[field]:
            errors.append(f"{field} changed")
    if datetime.datetime.fromisoformat(new["last_updated"]) <= datetime.datetime.fromisoformat(old["last_updated"]):
        errors.append("last_updated did not advance")
    return errors


def seed_certificate_outpost_reference(db):
    psql(db, f"""
        BEGIN;
        INSERT INTO authentik_outposts_outpost (uuid, name, type, _config)
        VALUES ('{CERTIFICATE_OUTPOST_FIXTURE_PK}', 'm8-cert-patch-ldap', 'ldap', '{{}}');
        INSERT INTO authentik_outposts_outpost_providers (outpost_id, provider_id)
        SELECT '{CERTIFICATE_OUTPOST_FIXTURE_PK}', id FROM authentik_core_provider WHERE name = 'm4-ldap';
        UPDATE authentik_providers_ldap_ldapprovider SET certificate_id = (
            SELECT kp_uuid FROM authentik_crypto_certificatekeypair WHERE name = '{CERTIFICATE_RENAMED}'
        ) WHERE provider_ptr_id = (SELECT id FROM authentik_core_provider WHERE name = 'm4-ldap');
        COMMIT;
    """)


def seed_certificate_legacy(db):
    pem = public_rsa_pem(db, RSA_FIXTURE_INVALID_PARAMETERS)
    psql(db, f"""
        INSERT INTO authentik_crypto_certificatekeypair
            (kp_uuid, name, created, last_updated, certificate_data, key_data, cert_subject)
        SELECT '{CERTIFICATE_LEGACY_FIXTURE_PK}', 'm8-cert-legacy', created, created,
            $public_pem${pem}$public_pem$, '', 'legacy subject'
        FROM authentik_crypto_certificatekeypair WHERE name = 'm7-cert-rsa';
    """)


def certificate_cases():
    base = CERTIFICATE_PATH
    no_key = base + "{cert:m7-cert-nokey}/"
    view_only = base + "{cert:m7-cert-ecdsa}/"
    bare_name = 'm7-cert "bare" é'
    bare = f"{{cert:{bare_name}}}"
    brands = "/api/v3/core/brands/"
    brand = brands + "{brand:m8-cert-delete.test}/"
    public = {"name": "m8-public-rsa", "certificate_data": PUBLIC_RSA_FIXTURE}
    uploaded = base + "{cert:m8-public-rsa}/"
    renamed = base + f"{{cert:{CERTIFICATE_RENAMED}}}/"
    rename = {"name": f"  {CERTIFICATE_RENAMED}  "}
    same_name = {"name": CERTIFICATE_RENAMED}
    return [
        ("cert create anonymous", "POST", base, None, public, JSON),
        ("cert create forbidden", "POST", base, "m7-m6-none", public, JSON),
        ("cert create public RSA", "POST", base, ADMIN, public, JSON),
        ("cert create duplicate name", "POST", base, ADMIN, public, JSON),
        ("cert create missing PEM", "POST", base, ADMIN, {"name": "m8-cert-no-pem"}, JSON),
        ("cert create invalid PEM", "POST", base, ADMIN,
         {"name": "m8-cert-invalid", "certificate_data": "not a certificate"}, JSON),
        ("cert create extra DER element", "POST", base, ADMIN,
         {"name": "m8-cert-extra-der", "certificate_data": RSA_FIXTURE_EXTRA_ELEMENT}, JSON),
        ("cert create invalid explicit key", "POST", base, ADMIN,
         {**public, "name": "m8-cert-invalid-key", "key_data": "not a private key"}, JSON),
        ("cert patch anonymous", "PATCH", uploaded, None, rename, JSON),
        ("cert patch forbidden", "PATCH", uploaded, "m7-m6-none", rename, JSON),
        ("cert patch with view only", "PATCH", view_only, "m7-m6-child-direct", rename, JSON),
        ("cert patch filtered", "PATCH", uploaded + "?has_key=true", ADMIN, rename, JSON),
        ("cert patch duplicate name", "PATCH", uploaded, ADMIN, {"name": "m7-cert-rsa"}, JSON),
        ("cert patch blank name", "PATCH", uploaded, ADMIN, {"name": "   "}, JSON),
        ("cert patch public RSA name", "PATCH", uploaded + "?name=m8-public-rsa&key_type=rsa",
         ADMIN, rename, JSON),
        # The bare fixture already has public RSA PEM and deliberately NULL
        # derived metadata. Keeping its name also exercises self-exclusion.
        ("cert patch restores RSA metadata", "PATCH", base + bare + "/", ADMIN,
         {"name": bare_name}, JSON),
        ("cert put public RSA", "PUT", renamed, ADMIN,
         {**same_name, "certificate_data": PUBLIC_RSA_FIXTURE}, JSON),
        ("cert patch PEM", "PATCH", renamed, ADMIN, {"certificate_data": PUBLIC_RSA_FIXTURE}, JSON),
        ("cert patch explicit empty key", "PATCH", renamed, ADMIN, {**same_name, "key_data": ""}, JSON),
        ("cert patch with stored key", "PATCH", base + "{cert:m7-cert-rsa}/", ADMIN,
         {"name": "m7-cert-rsa"}, JSON),
        ("cert patch public non-RSA", "PATCH", no_key, ADMIN, {"name": "m7-cert-nokey"}, JSON),
        (CERTIFICATE_OUTPOST_PATCH, "PATCH", renamed, ADMIN, same_name, JSON),
        (CERTIFICATE_LEGACY_PATCH, "PATCH", base + CERTIFICATE_LEGACY_FIXTURE_PK + "/", ADMIN,
         {"name": "m8-cert-legacy-renamed"}, JSON),
        ("cert delete uploaded RSA", "DELETE", renamed, ADMIN, None, None),
        ("cert delete anonymous", "DELETE", no_key, None, None, None),
        ("cert delete forbidden", "DELETE", no_key, "m7-m6-none", None, None),
        ("cert view by object grant", "GET", view_only, "m7-m6-child-direct", None, None),
        ("cert delete with view only", "DELETE", view_only, "m7-m6-child-direct", None, None),
        ("cert delete filtered", "DELETE", no_key + "?has_key=true", ADMIN, None, None),
        ("cert delete unreferenced", "DELETE", no_key, ADMIN, None, None),
        ("cert delete missing", "DELETE", base + "00000000-0000-4000-8000-000000000000/", ADMIN, None, None),
        ("cert referenced brand fixture", "POST", brands, ADMIN,
         {"domain": "m8-cert-delete.test", "web_certificate": bare}, JSON),
        ("cert patch brand reference", "PATCH", base + bare + "/", ADMIN, {"name": bare_name}, JSON),
        ("cert delete referenced", "DELETE", base + bare + "/", ADMIN, None, None),
        ("cert referenced brand cleanup", "DELETE", brand, ADMIN, None, None),
    ]


def role_cases():
    """(name, method, path, token, body, content type), in run order."""
    roles = "/api/v3/rbac/roles/"
    return [
        ("create", "POST", roles, ADMIN, {"name": "m8-role-a"}, JSON),
        ("create duplicate", "POST", roles, ADMIN, {"name": "m8-role-a"}, JSON),
        ("create blank", "POST", roles, ADMIN, {"name": ""}, JSON),
        ("create missing", "POST", roles, ADMIN, {}, JSON),
        ("create null", "POST", roles, ADMIN, {"name": None}, JSON),
        ("create wrong type", "POST", roles, ADMIN, {"name": ["x"]}, JSON),
        ("create invalid json", "POST", roles, ADMIN, b'{"name": ', JSON),
        ("create form", "POST", roles, ADMIN, b"name=m8-role-form", "application/x-www-form-urlencoded"),
        ("create unicode", "POST", roles, ADMIN, {"name": "m8-r\u00f6le \U0001f600"}, JSON),
        ("create extra fields", "POST", roles, ADMIN, {"name": "m8-role-extra", "pk": "x", "managed": "y"}, JSON),
        ("create anonymous", "POST", roles, None, {"name": "m8-role-anon"}, JSON),
        ("create no permission", "POST", roles, "m7-m6-none", {"name": "m8-role-none"}, JSON),
        ("create model permission", "POST", roles, "m7-m6-direct", {"name": "m8-role-direct"}, JSON),
        ("create integer", "POST", roles, ADMIN, {"name": 5}, JSON),
        ("create bool", "POST", roles, ADMIN, {"name": True}, JSON),
        ("create trimmed", "POST", roles, ADMIN, {"name": "  m8-role-trim\t"}, JSON),
        ("create trimmed duplicate", "POST", roles, ADMIN, {"name": "m8-role-trim "}, JSON),
        ("create whitespace", "POST", roles, ADMIN, {"name": " \n "}, JSON),
        ("create array body", "POST", roles, ADMIN, [{"name": "m8-role-list"}], JSON),
        ("create charset", "POST", roles, ADMIN, {"name": "m8-role-charset"}, JSON + "; charset=utf-8"),
        ("create repeated key", "POST", roles, ADMIN, b'{"name": "m8-role-first", "name": "m8-role-last"}', JSON),
        ("patch rename", "PATCH", roles + "{role:m8-role-a}/", ADMIN, {"name": "m8-role-b"}, JSON),
        ("patch same", "PATCH", roles + "{role:m8-role-b}/", ADMIN, {"name": "m8-role-b"}, JSON),
        ("patch duplicate", "PATCH", roles + "{role:m8-role-b}/", ADMIN, {"name": "m8-role-extra"}, JSON),
        ("put", "PUT", roles + "{role:m8-role-b}/", ADMIN, {"name": "m8-role-c"}, JSON),
        ("put missing", "PUT", roles + "{role:m8-role-c}/", ADMIN, {}, JSON),
        ("patch no permission", "PATCH", roles + "{role:m8-role-c}/", "m7-m6-none", {"name": "x"}, JSON),
        ("patch missing role", "PATCH", roles + "00000000-0000-4000-8000-000000000000/", ADMIN, {"name": "x"}, JSON),
        ("patch invalid pk", "PATCH", roles + "not-a-uuid/", ADMIN, {"name": "x"}, JSON),
        ("patch anonymous", "PATCH", roles + "{role:m8-role-c}/", None, {"name": "x"}, JSON),
        ("patch empty", "PATCH", roles + "{role:m8-role-c}/", ADMIN, {}, JSON),
        ("patch blank", "PATCH", roles + "{role:m8-role-c}/", ADMIN, {"name": ""}, JSON),
        ("patch form", "PATCH", roles + "{role:m8-role-c}/", ADMIN, b"name=y", "application/x-www-form-urlencoded"),
        ("patch model permission", "PATCH", roles + "{role:m8-role-c}/", "m7-m6-direct", {"name": "m8-role-c"}, JSON),
        ("put extra fields", "PUT", roles + "{role:m8-role-c}/", ADMIN, {"name": "m8-role-c", "managed": "z"}, JSON),
        ("delete anonymous", "DELETE", roles + "{role:m8-role-c}/", None, None, None),
        ("delete", "DELETE", roles + "{role:m8-role-c}/", ADMIN, None, None),
        ("delete again", "DELETE", roles + "{role:m8-role-c}/", ADMIN, None, None),
        ("delete with members", "DELETE", roles + "{role:m6-dup-a}/", ADMIN, None, None),
        ("delete no permission", "DELETE", roles + "{role:m6-model}/", "m7-m6-none", None, None),
        ("delete model permission", "DELETE", roles + "{role:5}/", "m7-m6-direct", None, None),
        ("delete with permissions", "DELETE", roles + "{role:m6-model}/", ADMIN, None, None),
        ("delete created", "DELETE", roles + "{role:m8-role-trim}/", ADMIN, None, None),
    ]


def notification_cases():
    """The fixture's notifications (tests/api/populate.py): n0 and n1 are
    akadmin's, n2 (unseen, with an event) and n3 m6-direct's."""
    base = "/api/v3/events/notifications/"
    n0, n1, n2, n3 = (base + "{notification:m7 body %d \"q\"}/" % i for i in range(4))
    owner, other = "m7-m6-direct", "m7-m6-none"
    seen = base + "mark_all_seen/"
    return [
        ("notification patch owner", "PATCH", n2, owner, {"seen": True}, JSON),
        ("notification patch other owner", "PATCH", n1, owner, {"seen": False}, JSON),
        ("notification patch no permission", "PATCH", n2, other, {"seen": False}, JSON),
        ("notification patch anonymous", "PATCH", n2, None, {"seen": False}, JSON),
        ("notification patch fields", "PATCH", n0, ADMIN, {"hyperlink": "  https://x.test/ ", "hyperlink_label": None, "seen": "no"}, JSON),
        ("notification patch blank", "PATCH", n0, ADMIN, {"hyperlink": "", "hyperlink_label": "   "}, JSON),
        ("notification patch errors", "PATCH", n0, ADMIN, {"hyperlink": "x" * 4097, "hyperlink_label": 5, "seen": "maybe"}, JSON),
        ("notification patch types", "PATCH", n0, ADMIN, {"hyperlink": [1], "hyperlink_label": True, "seen": [True]}, JSON),
        ("notification patch null seen", "PATCH", n0, ADMIN, {"seen": None}, JSON),
        ("notification patch float seen", "PATCH", n0, ADMIN, {"seen": 1.0}, JSON),
        ("notification patch fraction seen", "PATCH", n0, ADMIN, {"seen": 0.5}, JSON),
        ("notification patch integer seen", "PATCH", n0, ADMIN, {"seen": 0}, JSON),
        ("notification patch upper seen", "PATCH", n0, ADMIN, {"seen": "TRUE", "hyperlink_label": 7}, JSON),
        ("notification patch mixed seen", "PATCH", n0, ADMIN, {"seen": "oFf"}, JSON),
        ("notification patch max length", "PATCH", n0, ADMIN, {"hyperlink": "\u00e9" * 4096}, JSON),
        ("notification patch event", "PATCH", n0, ADMIN, {"event": None}, JSON),
        ("notification patch form", "PATCH", n0, ADMIN, b"seen=true", "application/x-www-form-urlencoded"),
        ("notification put read-only", "PUT", n3, owner, {"seen": False, "hyperlink": "h", "pk": "x", "body": "changed", "severity": "alert"}, JSON),
        ("notification put empty", "PUT", n3, owner, {}, JSON),
        ("notification patch missing", "PATCH", base + "00000000-0000-4000-8000-000000000000/", ADMIN, {}, JSON),
        ("notification patch invalid pk", "PATCH", base + "nope/", ADMIN, {}, JSON),
        ("mark all seen", "POST", seen, owner, None, None),
        ("mark all seen again", "POST", seen, owner, None, None),
        ("mark all seen anonymous", "POST", seen, None, None, None),
        ("mark all seen form body", "POST", seen, ADMIN, b"x=1", "application/x-www-form-urlencoded"),
        ("mark all seen get", "GET", seen, ADMIN, None, None),
        ("mark all seen put", "PUT", seen, ADMIN, {}, JSON),
        ("notification delete other owner", "DELETE", n1, owner, None, None),
        ("notification delete owner", "DELETE", n3, owner, None, None),
        ("notification delete again", "DELETE", n3, owner, None, None),
        ("notification delete invalid pk", "DELETE", base + "nope/", ADMIN, None, None),
        ("notification delete admin", "DELETE", n1, ADMIN, None, None),
    ]



def initial_permission_cases():
    """InitialPermissions on a role nobody holds (so no request's own
    initial permissions apply). Permission ids are the fixture's serial
    ids; the larger lists exercise CPython's set order for the m2m rows."""
    base = "/api/v3/rbac/initial_permissions/"
    roles = "/api/v3/rbac/roles/"
    role = "{role:m8-ip-role}"
    a, b = base + "{initial:m8-ip-a}/", base + "{initial:m8-ip-b}/"
    many = [700, 9, 8, 300, 17, 1, 64, 33, 2, 500, 129, 9, 700]
    return [
        ("ip role", "POST", roles, ADMIN, {"name": "m8-ip-role"}, JSON),
        ("ip create", "POST", base, ADMIN, {"name": "m8-ip-a", "role": role, "permissions": [3, 1, 2]}, JSON),
        ("ip create many", "POST", base, ADMIN, {"name": "m8-ip-b", "role": role, "permissions": many}, JSON),
        ("ip create no permissions key", "POST", base, ADMIN, {"name": "m8-ip-c", "role": role}, JSON),
        ("ip create empty permissions", "POST", base, ADMIN, {"name": "m8-ip-d", "role": role, "permissions": []}, JSON),
        ("ip create duplicate", "POST", base, ADMIN, {"name": "m8-ip-a", "role": role}, JSON),
        ("ip create long name", "POST", base, ADMIN, {"name": "x" * 151, "role": role}, JSON),
        ("ip create max name", "POST", base, ADMIN, {"name": "y" * 150, "role": role}, JSON),
        ("ip create missing role", "POST", base, ADMIN, {"name": "m8-ip-e"}, JSON),
        ("ip create null role", "POST", base, ADMIN, {"name": "m8-ip-e", "role": None}, JSON),
        ("ip create invalid role", "POST", base, ADMIN, {"name": "m8-ip-e", "role": "nope"}, JSON),
        ("ip create unknown role", "POST", base, ADMIN, {"name": "m8-ip-e", "role": "00000000-0000-4000-8000-000000000000"}, JSON),
        ("ip create integer role", "POST", base, ADMIN, {"name": "m8-ip-e", "role": 5}, JSON),
        ("ip create negative role", "POST", base, ADMIN, {"name": "m8-ip-e", "role": -5}, JSON),
        ("ip create bool role", "POST", base, ADMIN, {"name": "m8-ip-e", "role": True}, JSON),
        ("ip create list role", "POST", base, ADMIN, {"name": "m8-ip-e", "role": [role]}, JSON),
        ("ip create permissions string", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": "1"}, JSON),
        ("ip create permissions int", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": 1}, JSON),
        ("ip create permissions null", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": None}, JSON),
        ("ip create permission bool", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": [1, True]}, JSON),
        ("ip create permission null", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": [None]}, JSON),
        ("ip create permission text", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": ["abc"]}, JSON),
        ("ip create permission digits", "POST", base, ADMIN, {"name": "m8-ip-f", "role": role, "permissions": ["7", "007"]}, JSON),
        ("ip create permission unknown", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": [1, 999999]}, JSON),
        ("ip create permission huge", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": [99999999999]}, JSON),
        ("ip create permission list", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": [[1]]}, JSON),
        ("ip create permission dict", "POST", base, ADMIN, {"name": "m8-ip-e", "role": role, "permissions": [{"a": 1}]}, JSON),
        ("ip create several errors", "POST", base, ADMIN, {"name": "", "role": "nope", "permissions": "x"}, JSON),
        ("ip create anonymous", "POST", base, None, {"name": "m8-ip-e", "role": role}, JSON),
        ("ip create no permission", "POST", base, "m7-m6-none", {"name": "m8-ip-e", "role": role}, JSON),
        ("ip patch rename", "PATCH", a, ADMIN, {"name": "m8-ip-a2"}, JSON),
        ("ip patch same name", "PATCH", base + "{initial:m8-ip-a2}/", ADMIN, {"name": "m8-ip-a2"}, JSON),
        ("ip patch duplicate", "PATCH", base + "{initial:m8-ip-a2}/", ADMIN, {"name": "m8-ip-b"}, JSON),
        ("ip patch permissions overlap", "PATCH", b, ADMIN, {"permissions": [3, 4, 5, 700, 64, 100, 129]}, JSON),
        ("ip patch permissions repeated", "PATCH", b, ADMIN, {"permissions": [5, 5, 64, 3, 3]}, JSON),
        ("ip patch permissions clear", "PATCH", b, ADMIN, {"permissions": []}, JSON),
        ("ip patch permissions refill", "PATCH", b, ADMIN, {"permissions": many + [40, 72, 136, 264, 520]}, JSON),
        ("ip patch role", "PATCH", b, ADMIN, {"role": "{role:m6-object}"}, JSON),
        ("ip put", "PUT", b, ADMIN, {"name": "m8-ip-b", "role": role, "permissions": [2]}, JSON),
        ("ip put missing role", "PUT", b, ADMIN, {"name": "m8-ip-b"}, JSON),
        ("ip put without permissions", "PUT", b, ADMIN, {"name": "m8-ip-b", "role": role}, JSON),
        ("ip patch empty", "PATCH", b, ADMIN, {}, JSON),
        ("ip patch no permission", "PATCH", b, "m7-m6-none", {"name": "x"}, JSON),
        ("ip patch missing", "PATCH", base + "999999/", ADMIN, {}, JSON),
        ("ip patch invalid pk", "PATCH", base + "abc/", ADMIN, {}, JSON),
        ("ip delete", "DELETE", b, ADMIN, None, None),
        ("ip delete renamed", "DELETE", base + "{initial:m8-ip-a2}/", ADMIN, None, None),
        ("ip delete no permission", "DELETE", base + "{initial:m8-ip-f}/", "m7-m6-none", None, None),
        ("ip delete empty", "DELETE", base + "{initial:m8-ip-c}/", ADMIN, None, None),
        ("ip role delete", "DELETE", roles + "{role:m8-ip-role}/", ADMIN, None, None),
    ]


def entitlement_cases():
    """Application entitlements (a `PolicyBindingModel` child). m6-none gets
    a role with model-wide add/change/delete/view on entitlements but no
    view on applications, for `validate_app`'s refusal."""
    base = "/api/v3/core/application_entitlements/"
    app0, app1, app2 = "{app:m4-app-0}", "{app:m4-app-1}", "{app:m4-app-2}"
    a, b = base + "{entitlement:m8-ent-a2}/", base + "{entitlement:m8-ent-b}/"
    limited = "m7-m6-none"
    perms = [f"authentik_core.{p}_applicationentitlement" for p in ("add", "change", "delete", "view")]
    return [
        ("ent role", "POST", "/api/v3/rbac/roles/", ADMIN, {"name": "m8-ent-role"}, JSON),
        ("ent role assign", "POST", "/api/v3/rbac/permissions/assigned_by_roles/{role:m8-ent-role}/assign/", ADMIN, {"permissions": perms}, JSON),
        ("ent user role", "PATCH", "/api/v3/core/users/{user:m6-none}/", ADMIN, {"roles": ["{role:m8-ent-role}"]}, JSON),
        ("ent create", "POST", base, ADMIN, {"name": "m8-ent-a", "app": app0, "attributes": {"b": 1, "a": [1, "x"], "nested": {"z": True, "y": None}}}, JSON),
        ("ent create default attributes", "POST", base, ADMIN, {"name": "m8-ent-b", "app": app1}, JSON),
        ("ent create duplicate", "POST", base, ADMIN, {"name": "m8-ent-a", "app": app0}, JSON),
        ("ent create same name other app", "POST", base, ADMIN, {"name": "m8-ent-a", "app": app1, "attributes": []}, JSON),
        ("ent create trimmed duplicate", "POST", base, ADMIN, {"name": " m8-ent-a ", "app": app0}, JSON),
        ("ent create missing", "POST", base, ADMIN, {}, JSON),
        ("ent create blank name", "POST", base, ADMIN, {"name": " ", "app": app0}, JSON),
        ("ent create null app", "POST", base, ADMIN, {"name": "m8-ent-c", "app": None}, JSON),
        ("ent create invalid app", "POST", base, ADMIN, {"name": "m8-ent-c", "app": "nope"}, JSON),
        ("ent create unknown app", "POST", base, ADMIN, {"name": "m8-ent-c", "app": "00000000-0000-4000-8000-000000000000"}, JSON),
        ("ent create null attributes", "POST", base, ADMIN, {"name": "m8-ent-c", "app": app0, "attributes": None}, JSON),
        ("ent create string attributes", "POST", base, ADMIN, {"name": "m8-ent-c", "app": app2, "attributes": "x"}, JSON),
        ("ent create escaped attributes", "POST", base, ADMIN, {"name": "m8-ent-d", "app": app2, "attributes": {"s": "\u00e9\n\t\"\\ \U0001f600 \u0001 \u2028", "": 0, "big": 2**62}}, JSON),
        ("ent create float attributes", "POST", base, ADMIN, {"name": "m8-ent-e", "app": app2, "attributes": {"f": 1.5}}, JSON),
        ("ent create duplicate keys", "POST", base, ADMIN, b'{"name": "m8-ent-f", "app": "{app:m4-app-2}", "attributes": {"k": 1, "k": 2}}', JSON),
        ("ent create no app access", "POST", base, limited, {"name": "m8-ent-g", "app": app0}, JSON),
        ("ent create no app access and blank", "POST", base, limited, {"name": "", "app": app0}, JSON),
        ("ent create no permission", "POST", base, "m7-m6-direct", {"name": "m8-ent-g", "app": app0}, JSON),
        ("ent create anonymous", "POST", base, None, {"name": "m8-ent-g", "app": app0}, JSON),
        ("ent patch rename", "PATCH", base + "{entitlement:m8-ent-d}/", ADMIN, {"name": "m8-ent-a2"}, JSON),
        ("ent patch attributes order", "PATCH", a, ADMIN, {"attributes": {"z": 1, "a": 2, "m": {"y": 1, "b": 2}}}, JSON),
        ("ent patch app", "PATCH", a, ADMIN, {"app": app0}, JSON),
        ("ent patch to duplicate", "PATCH", a, ADMIN, {"name": "m8-ent-a"}, JSON),
        ("ent patch empty", "PATCH", a, ADMIN, {}, JSON),
        ("ent put", "PUT", a, ADMIN, {"name": "m8-ent-a2", "app": app2, "attributes": {"k": "v"}}, JSON),
        ("ent put missing app", "PUT", a, ADMIN, {"name": "m8-ent-a2"}, JSON),
        ("ent patch limited", "PATCH", b, limited, {"attributes": {"by": "m6-none"}}, JSON),
        ("ent patch limited app", "PATCH", b, limited, {"app": app0}, JSON),
        ("ent patch no permission", "PATCH", b, "m7-m6-direct", {"name": "x"}, JSON),
        ("ent patch missing", "PATCH", base + "00000000-0000-4000-8000-000000000000/", ADMIN, {}, JSON),
        ("ent binding", "POST", "/api/v3/policies/bindings/", ADMIN, {"target": "{entitlement:m8-ent-b}", "group": "{group:m6-g-super}", "order": 0}, JSON),
        ("ent delete with binding", "DELETE", b, ADMIN, None, None),
        ("ent delete limited", "DELETE", a, limited, None, None),
        ("ent delete again", "DELETE", base + "{entitlement:m8-ent-a2}/", ADMIN, None, None),
        ("ent delete admin", "DELETE", base + "{entitlement:m8-ent-a}/", ADMIN, None, None),
        ("ent role delete", "DELETE", "/api/v3/rbac/roles/{role:m8-ent-role}/", ADMIN, None, None),
    ]

def rule_cases():
    """Notification rules (a `PolicyBindingModel` child with a UUID-keyed
    m2m): every field kind's branches, `transports` set in CPython's UUID
    set order, the nested `GroupSerializer` under `include_users`, and
    deletes with and without through rows or a binding."""
    base = "/api/v3/events/rules/"
    t = {n: "{transport:%s}" % n for n in ("m7-webhook", "m7-slack é", "m7-email", "m7-local")}
    tw, ts, te, tl = t.values()
    group = "{group:m6-g-parent}"
    a, b = base + "{rule:m8-rule-a}/", base + "{rule:m8-rule-b}/"
    return [
        ("rule create minimal", "POST", base, ADMIN, {"name": "m8-rule-a"}, JSON),
        ("rule create full", "POST", base, ADMIN, {"name": "m8-rule-b", "transports": [tw, ts, te, tl], "severity": "warning", "destination_group": group, "destination_event_user": True}, JSON),
        ("rule create repeated transports", "POST", base, ADMIN, {"name": "m8-rule-c", "transports": [tl, tw, tl, te, tw], "severity": "alert"}, JSON),
        ("rule create include_users false", "POST", base + "?include_users=false", ADMIN, {"name": "m8-rule-d", "destination_group": "{group:m7-group}"}, JSON),
        ("rule create duplicate", "POST", base, ADMIN, {"name": "m8-rule-a"}, JSON),
        ("rule create trimmed duplicate", "POST", base, ADMIN, {"name": "  m8-rule-a\t"}, JSON),
        ("rule create duplicate fixture", "POST", base, ADMIN, {"name": "m7-rule-b"}, JSON),
        ("rule create missing", "POST", base, ADMIN, {}, JSON),
        ("rule create blank", "POST", base, ADMIN, {"name": " "}, JSON),
        ("rule create null name", "POST", base, ADMIN, {"name": None}, JSON),
        ("rule create bad severity", "POST", base, ADMIN, {"name": "m8-rule-x", "severity": "fatal"}, JSON),
        ("rule create empty severity", "POST", base, ADMIN, {"name": "m8-rule-x", "severity": ""}, JSON),
        ("rule create int severity", "POST", base, ADMIN, {"name": "m8-rule-x", "severity": 1}, JSON),
        ("rule create bool severity", "POST", base, ADMIN, {"name": "m8-rule-x", "severity": True}, JSON),
        ("rule create null severity", "POST", base, ADMIN, {"name": "m8-rule-x", "severity": None}, JSON),
        ("rule create null group", "POST", base, ADMIN, {"name": "m8-rule-e", "destination_group": None}, JSON),
        ("rule create invalid group", "POST", base, ADMIN, {"name": "m8-rule-x", "destination_group": "nope"}, JSON),
        ("rule create unknown group", "POST", base, ADMIN, {"name": "m8-rule-x", "destination_group": "00000000-0000-4000-8000-000000000000"}, JSON),
        ("rule create int group", "POST", base, ADMIN, {"name": "m8-rule-x", "destination_group": 5}, JSON),
        ("rule create bool group", "POST", base, ADMIN, {"name": "m8-rule-x", "destination_group": False}, JSON),
        ("rule create transports str", "POST", base, ADMIN, {"name": "m8-rule-x", "transports": tw}, JSON),
        ("rule create transports null", "POST", base, ADMIN, {"name": "m8-rule-x", "transports": None}, JSON),
        ("rule create transports int", "POST", base, ADMIN, {"name": "m8-rule-x", "transports": 3}, JSON),
        ("rule create transports invalid", "POST", base, ADMIN, {"name": "m8-rule-x", "transports": [tw, "nope"]}, JSON),
        ("rule create transports unknown", "POST", base, ADMIN, {"name": "m8-rule-x", "transports": ["00000000-0000-4000-8000-000000000001"]}, JSON),
        ("rule create transports bool item", "POST", base, ADMIN, {"name": "m8-rule-x", "transports": [True]}, JSON),
        ("rule create transports empty", "POST", base, ADMIN, {"name": "m8-rule-f", "transports": []}, JSON),
        ("rule create bad event user", "POST", base, ADMIN, {"name": "m8-rule-x", "destination_event_user": "maybe"}, JSON),
        ("rule create string event user", "POST", base, ADMIN, {"name": "m8-rule-g", "destination_event_user": "on"}, JSON),
        ("rule create null event user", "POST", base, ADMIN, {"name": "m8-rule-x", "destination_event_user": None}, JSON),
        ("rule create several errors", "POST", base, ADMIN, {"name": "", "severity": "x", "destination_group": "nope", "transports": "x"}, JSON),
        ("rule create no permission", "POST", base, "m7-m6-none", {"name": "m8-rule-x"}, JSON),
        ("rule create anonymous", "POST", base, None, {"name": "m8-rule-x"}, JSON),
        ("rule patch transports overlap", "PATCH", b, ADMIN, {"transports": [te, tl, tl]}, JSON),
        ("rule patch transports reorder", "PATCH", b, ADMIN, {"transports": [tw, ts, te, tl]}, JSON),
        ("rule patch transports clear", "PATCH", b, ADMIN, {"transports": []}, JSON),
        ("rule patch severity and group", "PATCH", a, ADMIN, {"severity": "alert", "destination_group": group}, JSON),
        ("rule patch group null", "PATCH", a, ADMIN, {"destination_group": None}, JSON),
        ("rule patch rename", "PATCH", a, ADMIN, {"name": "m8-rule-a2"}, JSON),
        ("rule patch duplicate", "PATCH", base + "{rule:m8-rule-a2}/", ADMIN, {"name": "m8-rule-c"}, JSON),
        ("rule patch same name", "PATCH", base + "{rule:m8-rule-a2}/", ADMIN, {"name": "m8-rule-a2"}, JSON),
        ("rule patch empty", "PATCH", base + "{rule:m8-rule-a2}/", ADMIN, {}, JSON),
        ("rule patch fixture transports", "PATCH", base + "{rule:m7-rule-a}/", ADMIN, {"transports": [tl, tw]}, JSON),
        ("rule patch fixture include_users", "PATCH", base + "{rule:m7-rule-c}/?include_users=false", ADMIN, {"destination_event_user": True}, JSON),
        ("rule put", "PUT", base + "{rule:m8-rule-a2}/", ADMIN, {"name": "m8-rule-a3", "transports": [ts], "severity": "notice"}, JSON),
        ("rule put missing name", "PUT", base + "{rule:m8-rule-a3}/", ADMIN, {"severity": "alert"}, JSON),
        ("rule put extra fields", "PUT", base + "{rule:m8-rule-a3}/", ADMIN, {"name": "m8-rule-a3", "pk": "x", "destination_group_obj": {}}, JSON),
        ("rule patch no permission", "PATCH", base + "{rule:m7-rule-c}/", "m7-m6-none", {"name": "x"}, JSON),
        ("rule patch object permission", "PATCH", base + "{rule:m7-rule-c}/", "m7-m6-child-direct", {"name": "x"}, JSON),
        ("rule patch missing", "PATCH", base + "00000000-0000-4000-8000-000000000000/", ADMIN, {}, JSON),
        ("rule patch invalid pk", "PATCH", base + "nope/", ADMIN, {}, JSON),
        ("rule binding", "POST", "/api/v3/policies/bindings/", ADMIN, {"target": "{rule:m8-rule-f}", "group": "{group:m6-g-super}", "order": 0}, JSON),
        ("rule delete with binding", "DELETE", base + "{rule:m8-rule-f}/", ADMIN, None, None),
        ("rule delete anonymous", "DELETE", base + "{rule:m8-rule-c}/", None, None, None),
        ("rule delete no permission", "DELETE", base + "{rule:m8-rule-c}/", "m7-m6-none", None, None),
        ("rule delete with transports", "DELETE", base + "{rule:m8-rule-c}/", ADMIN, None, None),
        ("rule delete fixture", "DELETE", base + "{rule:m7-rule-a}/", ADMIN, None, None),
        ("rule delete plain", "DELETE", base + "{rule:m8-rule-a3}/", ADMIN, None, None),
        ("rule delete again", "DELETE", base + "{rule:m8-rule-a3}/", ADMIN, None, None),
    ]


def transport_cases():
    """Notification transports: `validate()`'s webhook URL rule (on the
    request's attrs only), `DomainlessURLValidator`, the built-in email
    templates, the nullable mapping keys, defaults, and deletes that take
    the rules' through rows with them."""
    base = "/api/v3/events/transports/"
    body, headers = "{mapping:m7-body}", "{mapping:m7-headers}"
    a = base + "{transport:m8-tr-a}/"
    return [
        ("tr create minimal", "POST", base, ADMIN, {"name": "m8-tr-a"}, JSON),
        ("tr create webhook", "POST", base, ADMIN, {"name": "m8-tr-b", "mode": "webhook", "webhook_url": "https://hooks.example.test/x?y=1#z", "webhook_mapping_body": body, "webhook_mapping_headers": headers, "send_once": True}, JSON),
        ("tr create slack", "POST", base, ADMIN, {"name": "m8-tr-c", "mode": "webhook_slack", "webhook_url": "http://localhost:8080/hook"}, JSON),
        ("tr create email", "POST", base, ADMIN, {"name": "m8-tr-d", "mode": "email", "email_subject_prefix": "", "email_template": "email/password_reset.html"}, JSON),
        ("tr create webhook no url", "POST", base, ADMIN, {"name": "m8-tr-x", "mode": "webhook"}, JSON),
        ("tr create webhook blank url", "POST", base, ADMIN, {"name": "m8-tr-x", "mode": "webhook_slack", "webhook_url": "  "}, JSON),
        ("tr create local blank url", "POST", base, ADMIN, {"name": "m8-tr-e", "mode": "local", "webhook_url": ""}, JSON),
        ("tr create bad url", "POST", base, ADMIN, {"name": "m8-tr-x", "mode": "webhook", "webhook_url": "not a url"}, JSON),
        ("tr create bad scheme", "POST", base, ADMIN, {"name": "m8-tr-x", "webhook_url": "gopher://example.test"}, JSON),
        ("tr create bare host", "POST", base, ADMIN, {"name": "m8-tr-f", "mode": "webhook", "webhook_url": "http://hooks"}, JSON),
        ("tr create ipv6", "POST", base, ADMIN, {"name": "m8-tr-g", "mode": "webhook", "webhook_url": "http://[::1]:9000/x"}, JSON),
        ("tr create bad ipv6", "POST", base, ADMIN, {"name": "m8-tr-x", "mode": "webhook", "webhook_url": "http://[::g]/"}, JSON),
        ("tr create bad url and mode", "POST", base, ADMIN, {"name": "m8-tr-x", "mode": "push", "webhook_url": "x"}, JSON),
        ("tr create bad template", "POST", base, ADMIN, {"name": "m8-tr-x", "email_template": "email/nope.html"}, JSON),
        ("tr create blank template", "POST", base, ADMIN, {"name": "m8-tr-x", "email_template": ""}, JSON),
        ("tr create unknown mapping", "POST", base, ADMIN, {"name": "m8-tr-x", "webhook_mapping_body": "00000000-0000-4000-8000-000000000000"}, JSON),
        ("tr create null mapping", "POST", base, ADMIN, {"name": "m8-tr-h", "webhook_mapping_body": None, "webhook_mapping_headers": None}, JSON),
        ("tr create duplicate", "POST", base, ADMIN, {"name": "m7-email"}, JSON),
        ("tr create missing", "POST", base, ADMIN, {}, JSON),
        ("tr create no permission", "POST", base, "m7-m6-none", {"name": "m8-tr-x"}, JSON),
        ("tr create anonymous", "POST", base, None, {"name": "m8-tr-x"}, JSON),
        ("tr patch mode webhook without url", "PATCH", base + "{transport:m7-webhook}/", ADMIN, {"mode": "webhook"}, JSON),
        ("tr patch url only", "PATCH", base + "{transport:m7-webhook}/", ADMIN, {"webhook_url": "https://other.example.test/"}, JSON),
        ("tr patch mapping null", "PATCH", base + "{transport:m7-webhook}/", ADMIN, {"webhook_mapping_body": None}, JSON),
        ("tr patch rename", "PATCH", a, ADMIN, {"name": "m8-tr-a2", "send_once": "true"}, JSON),
        ("tr patch empty", "PATCH", base + "{transport:m8-tr-a2}/", ADMIN, {}, JSON),
        ("tr put", "PUT", base + "{transport:m8-tr-a2}/", ADMIN, {"name": "m8-tr-a3", "mode": "email"}, JSON),
        ("tr put missing name", "PUT", base + "{transport:m8-tr-a3}/", ADMIN, {"mode": "local"}, JSON),
        ("tr patch object permission", "PATCH", base + "{transport:m7-local}/", "m7-m6-child-direct", {"name": "x"}, JSON),
        ("tr patch missing", "PATCH", base + "00000000-0000-4000-8000-000000000000/", ADMIN, {}, JSON),
        ("tr delete no permission", "DELETE", base + "{transport:m7-local}/", "m7-m6-none", None, None),
        ("tr delete used by rules", "DELETE", base + "{transport:m7-webhook}/", ADMIN, None, None),
        ("tr delete plain", "DELETE", base + "{transport:m8-tr-a3}/", ADMIN, None, None),
        ("tr delete again", "DELETE", base + "{transport:m8-tr-a3}/", ADMIN, None, None),
    ]


def brand_cases():
    """Brands: the replaced `domain` validators (unique only, against rows
    the database lets repeat), one default brand, `validate_file_name` on
    the three file fields, the flow/application/certificate keys, the
    `client_certificates` m2m, `attributes`, and `Brand.__str__` in the
    audit events."""
    base = "/api/v3/core/brands/"
    auth, inval = "{flow:default-authentication-flow}", "{flow:default-invalidation-flow}"
    c1, c2 = "{cert:m7-cert-rsa}", "{cert:m7-cert-ecdsa}"
    a = base + "{brand:m8-brand-a.test}/"
    return [
        ("brand create minimal", "POST", base, ADMIN, {"domain": "m8-brand-a.test"}, JSON),
        ("brand create full", "POST", base, ADMIN, {"domain": "m8-brand-b.test", "branding_title": "B é", "branding_logo": "https://cdn.example.test/logo.png", "branding_favicon": "fa://fa-star", "branding_custom_css": ".x { color: red; }", "branding_default_flow_background": "brand/%(theme)s/bg.jpg", "flow_authentication": auth, "flow_invalidation": inval, "default_application": "{app:m4-app-0}", "web_certificate": c1, "client_certificates": [c2, c1, c2], "attributes": {"z": 1, "a": {"y": [True, None]}}}, JSON),
        ("brand create duplicate", "POST", base, ADMIN, {"domain": "m7-one.test"}, JSON),
        ("brand create duplicate of repeated", "POST", base, ADMIN, {"domain": "m7-dup.test"}, JSON),
        ("brand create second default", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "default": True}, JSON),
        ("brand create not default", "POST", base, ADMIN, {"domain": "m8-brand-c.test", "default": False}, JSON),
        ("brand create missing domain", "POST", base, ADMIN, {"branding_title": "x"}, JSON),
        ("brand create blank title", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "branding_title": ""}, JSON),
        ("brand create bad logo chars", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "branding_logo": "my logo.png"}, JSON),
        ("brand create absolute logo", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "branding_logo": "/media/x.png"}, JSON),
        ("brand create parent favicon", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "branding_favicon": "a/../b.png"}, JSON),
        ("brand create hidden background", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "branding_default_flow_background": ".bg.jpg"}, JSON),
        ("brand create double slash", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "branding_logo": "a//b.png"}, JSON),
        ("brand create relative logo", "POST", base, ADMIN, {"domain": "m8-brand-d.test", "branding_logo": "media/public/logo.svg"}, JSON),
        ("brand create unknown flow", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "flow_recovery": "00000000-0000-4000-8000-000000000000"}, JSON),
        ("brand create invalid cert", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "web_certificate": "nope"}, JSON),
        ("brand create null keys", "POST", base, ADMIN, {"domain": "m8-brand-e.test", "flow_authentication": None, "default_application": None, "web_certificate": None, "client_certificates": []}, JSON),
        ("brand create list attributes", "POST", base, ADMIN, {"domain": "m8-brand-x.test", "attributes": [1]}, JSON),
        ("brand create several errors", "POST", base, ADMIN, {"domain": "", "branding_logo": "x y", "web_certificate": "nope", "attributes": "x"}, JSON),
        ("brand create no permission", "POST", base, "m7-m6-none", {"domain": "m8-brand-x.test"}, JSON),
        ("brand create anonymous", "POST", base, None, {"domain": "m8-brand-x.test"}, JSON),
        ("brand patch default brand default", "PATCH", base + "{brand:authentik-default}/", ADMIN, {"default": True, "branding_title": "authentik"}, JSON),
        ("brand patch to default", "PATCH", a, ADMIN, {"default": True}, JSON),
        ("brand patch domain to existing", "PATCH", a, ADMIN, {"domain": "m7-one.test"}, JSON),
        ("brand patch same domain", "PATCH", a, ADMIN, {"domain": "m8-brand-a.test"}, JSON),
        ("brand patch certificates", "PATCH", base + "{brand:m8-brand-b.test}/", ADMIN, {"client_certificates": [c1, "{cert:m7-cert-ed25519}"]}, JSON),
        ("brand patch attributes", "PATCH", base + "{brand:m8-brand-b.test}/", ADMIN, {"attributes": {"b": 2, "a": 1}}, JSON),
        ("brand patch fixture flows", "PATCH", base + "{brand:m7-full.test}/", ADMIN, {"flow_authentication": None, "flow_device_code": auth}, JSON),
        ("brand patch rename", "PATCH", a, ADMIN, {"domain": "m8-brand-a2.test", "branding_title": "A2"}, JSON),
        ("brand put", "PUT", base + "{brand:m8-brand-a2.test}/", ADMIN, {"domain": "m8-brand-a3.test"}, JSON),
        ("brand put missing domain", "PUT", base + "{brand:m8-brand-a3.test}/", ADMIN, {"branding_title": "x"}, JSON),
        ("brand patch object permission", "PATCH", base + "{brand:m7-one.test}/", "m7-m6-child-direct", {"branding_title": "x"}, JSON),
        ("brand patch no permission", "PATCH", base + "{brand:m7-one.test}/", "m7-m6-none", {"branding_title": "x"}, JSON),
        ("brand patch missing", "PATCH", base + "00000000-0000-4000-8000-000000000000/", ADMIN, {}, JSON),
        ("brand delete with certificates", "DELETE", base + "{brand:m8-brand-b.test}/", ADMIN, None, None),
        ("brand delete fixture", "DELETE", base + "{brand:m7-full.test}/", ADMIN, None, None),
        ("brand delete plain", "DELETE", base + "{brand:m8-brand-a3.test}/", ADMIN, None, None),
        ("brand delete again", "DELETE", base + "{brand:m8-brand-a3.test}/", ADMIN, None, None),
    ]


def group_cases():
    """Groups, first part: the group's own fields. m6-none gets a role with
    model-wide add/change/delete/view on groups but neither superuser
    permission, for `validate_is_superuser`'s refusals."""
    base = "/api/v3/core/groups/"
    limited = "m7-m6-none"
    perms = [f"authentik_core.{p}_group" for p in ("add", "change", "delete", "view")]
    a, s = base + "{group:m8-grp-a}/", base + "{group:m8-grp-s}/"
    return [
        ("grp role", "POST", "/api/v3/rbac/roles/", ADMIN, {"name": "m8-grp-role"}, JSON),
        ("grp role assign", "POST", "/api/v3/rbac/permissions/assigned_by_roles/{role:m8-grp-role}/assign/", ADMIN, {"permissions": perms}, JSON),
        ("grp user role", "PATCH", "/api/v3/core/users/{user:m6-none}/", ADMIN, {"roles": ["{role:m8-grp-role}"]}, JSON),
        ("grp create minimal", "POST", base, ADMIN, {"name": "m8-grp-a"}, JSON),
        ("grp create superuser", "POST", base, ADMIN, {"name": "m8-grp-s", "is_superuser": True}, JSON),
        ("grp create attributes", "POST", base, ADMIN, {"name": "m8-grp-b", "attributes": {"z": [1, "x"], "a": {"n": None}}}, JSON),
        ("grp create include_users false", "POST", base + "?include_users=false&include_children=true", ADMIN, {"name": "m8-grp-c"}, JSON),
        ("grp create duplicate", "POST", base, ADMIN, {"name": "m6-g-parent"}, JSON),
        ("grp create trimmed duplicate", "POST", base, ADMIN, {"name": " m8-grp-a "}, JSON),
        ("grp create blank", "POST", base, ADMIN, {"name": "  "}, JSON),
        ("grp create missing", "POST", base, ADMIN, {}, JSON),
        ("grp create null name", "POST", base, ADMIN, {"name": None}, JSON),
        ("grp create bad superuser", "POST", base, ADMIN, {"name": "m8-grp-x", "is_superuser": "maybe"}, JSON),
        ("grp create null superuser", "POST", base, ADMIN, {"name": "m8-grp-x", "is_superuser": None}, JSON),
        ("grp create list attributes", "POST", base, ADMIN, {"name": "m8-grp-x", "attributes": ["a"]}, JSON),
        ("grp create with users", "POST", base, ADMIN, {"name": "m8-grp-u", "users": []}, JSON),
        ("grp create limited", "POST", base, limited, {"name": "m8-grp-l"}, JSON),
        ("grp create limited not superuser", "POST", base, limited, {"name": "m8-grp-l2", "is_superuser": False}, JSON),
        ("grp create limited superuser", "POST", base, limited, {"name": "m8-grp-x", "is_superuser": True}, JSON),
        ("grp create limited superuser and blank", "POST", base, limited, {"name": "", "is_superuser": True}, JSON),
        ("grp create no permission", "POST", base, "m7-m6-direct", {"name": "m8-grp-x"}, JSON),
        ("grp create anonymous", "POST", base, None, {"name": "m8-grp-x"}, JSON),
        ("grp patch limited superuser", "PATCH", base + "{group:m8-grp-l}/", limited, {"is_superuser": True}, JSON),
        ("grp patch limited same superuser", "PATCH", base + "{group:m8-grp-l}/", limited, {"is_superuser": False, "attributes": {"by": "limited"}}, JSON),
        ("grp patch limited unset superuser", "PATCH", s, limited, {"is_superuser": False}, JSON),
        ("grp patch admin unset superuser", "PATCH", s, ADMIN, {"is_superuser": False}, JSON),
        ("grp patch rename", "PATCH", a, ADMIN, {"name": "m8-grp-a2"}, JSON),
        ("grp patch duplicate", "PATCH", base + "{group:m8-grp-a2}/", ADMIN, {"name": "m6-g-child"}, JSON),
        ("grp patch same name", "PATCH", base + "{group:m8-grp-a2}/", ADMIN, {"name": "m8-grp-a2"}, JSON),
        ("grp patch attributes order", "PATCH", base + "{group:m8-grp-b}/", ADMIN, {"attributes": {"y": 1, "b": 2}}, JSON),
        ("grp patch empty", "PATCH", base + "{group:m8-grp-b}/", ADMIN, {}, JSON),
        ("grp patch fixture with members", "PATCH", base + "{group:m6-g-super}/?include_parents=true&include_inherited_roles=true", ADMIN, {"attributes": {"k": "v"}}, JSON),
        ("grp patch fixture parent", "PATCH", base + "{group:m6-g-parent}/?include_children=true", ADMIN, {"name": "m6-g-parent"}, JSON),
        ("grp patch with parents", "PATCH", base + "{group:m8-grp-b}/", ADMIN, {"parents": []}, JSON),
        ("grp put", "PUT", base + "{group:m8-grp-b}/", ADMIN, {"name": "m8-grp-b"}, JSON),
        ("grp patch no permission", "PATCH", base + "{group:m6-g-child}/", "m7-m6-direct", {"name": "x"}, JSON),
        ("grp patch missing", "PATCH", base + "00000000-0000-4000-8000-000000000000/", ADMIN, {}, JSON),
        ("grp delete anonymous", "DELETE", base + "{group:m8-grp-a2}/", None, None, None),
        ("grp delete no permission", "DELETE", base + "{group:m8-grp-a2}/", "m7-m6-direct", None, None),
        ("grp delete limited", "DELETE", base + "{group:m8-grp-l2}/", limited, None, None),
        ("grp delete with parentage", "DELETE", base + "{group:m6-g-grandchild}/", ADMIN, None, None),
        ("grp delete rule destination", "DELETE", base + "{group:m7-group}/", ADMIN, None, None),
        ("grp delete with members", "DELETE", base + "{group:m6-g-super-child}/", ADMIN, None, None),
        ("grp delete plain", "DELETE", base + "{group:m8-grp-a2}/", ADMIN, None, None),
        ("grp delete again", "DELETE", base + "{group:m8-grp-a2}/", ADMIN, None, None),
        ("grp role delete", "DELETE", "/api/v3/rbac/roles/{role:m8-grp-role}/", ADMIN, None, None),
    ]


GROUP_RENDER_FALLBACK = "rel create with oversized hidden parent attributes"
GROUP_LARGE_PARENT = "00000000-0000-4000-8000-000000000083"
GROUP_DELETE_ROOT, GROUP_DELETE_PIVOT, GROUP_DELETE_CHILD, GROUP_DELETE_OTHER = (
    f"00000000-0000-4000-8000-{n:012x}" for n in range(0x84, 0x88)
)
GROUP_DELETE_NODES = tuple(f"00000000-0000-4000-8000-{n:012x}" for n in range(0x88, 0x8C))
GROUP_DELETE_DENIED = "rel delete multi-edge without permission"
GROUP_DELETE_MULTI = "rel delete multi-edge with users and roles"
GROUP_DELETE_CASES = {
    "grp delete with parentage": (204, True),
    "grp delete rule destination": (204, False),
    "grp delete with members": (204, False),  # Parentage plus m7-rule-c.
    "rel delete with parent": (204, True),
    "rel delete with children": (204, True),
    GROUP_DELETE_DENIED: (404, True),
    GROUP_DELETE_MULTI: (204, True),
}
GROUP_DELETE_REMAINING = [(GROUP_DELETE_CHILD, GROUP_DELETE_ROOT)]
GROUP_DELETE_ANCESTRY = {
    GROUP_DELETE_DENIED: [
        (GROUP_DELETE_PIVOT, GROUP_DELETE_ROOT),
        (GROUP_DELETE_PIVOT, GROUP_DELETE_OTHER),
        *GROUP_DELETE_REMAINING,
        (GROUP_DELETE_CHILD, GROUP_DELETE_PIVOT),
        (GROUP_DELETE_CHILD, GROUP_DELETE_OTHER),
    ],
    GROUP_DELETE_MULTI: GROUP_DELETE_REMAINING,
}
GROUP_RUST_CASES = {
    "rel create users": 201, "rel create roles": 201, "rel create parents": 201,
    "rel create children": 201, "rel create everything": 201,
    "rel patch users replace": 200, "rel patch users clear": 200,
    "rel patch limited add user": 400, "rel patch limited inherited parent": 400,
    "rel patch roles": 200, "rel patch parents add": 200, "rel patch parents drop": 200,
    "rel put defaults": 200, "rel put missing name": 400, "rel put full": 200,
    "rel delete with users and roles": 204, "rel create with hidden parent and user": 201,
}


def seed_group_render_fallback(db):
    # The public serializer excludes parents_obj here. A renderer that eagerly
    # encodes the hidden parent sees an integer outside orjson's range.
    psql(db, f"""INSERT INTO authentik_core_group (group_uuid, name, attributes, is_superuser)
        VALUES ('{GROUP_LARGE_PARENT}', 'm8-rel-large-parent', '{{"large":18446744073709551616}}', false);""")


def seed_group_delete(db, known):
    root, pivot, child, other = GROUP_DELETE_ROOT, GROUP_DELETE_PIVOT, GROUP_DELETE_CHILD, GROUP_DELETE_OTHER
    keep, first, second, third = GROUP_DELETE_NODES
    # Insert out of PK order, with the first audited node found via parent_id
    # and the other two via child_id. All three must be sorted together.
    psql(db, f"""
        INSERT INTO authentik_core_group (group_uuid, name, attributes, is_superuser) VALUES
          ('{root}', 'm8-rel-delete-root', '{{}}', false),
          ('{pivot}', 'm8-rel-delete-pivot', '{{}}', false),
          ('{child}', 'm8-rel-delete-child', '{{}}', false),
          ('{other}', 'm8-rel-delete-other', '{{}}', false);
        INSERT INTO authentik_core_groupparentage (uuid, child_id, parent_id) VALUES
          ('{third}', '{pivot}', '{other}'), ('{keep}', '{child}', '{root}'),
          ('{first}', '{child}', '{pivot}'), ('{second}', '{pivot}', '{root}');
        INSERT INTO authentik_core_group_roles (group_id, role_id)
          SELECT '{pivot}', uuid FROM authentik_rbac_role WHERE name = 'm6-parent';
        INSERT INTO authentik_core_user_groups (group_id, user_id)
          SELECT '{pivot}', id FROM authentik_core_user WHERE username = 'm7-user-c';
    """)
    known.update(key.replace("-", "") for key in (root, pivot, child, other, *GROUP_DELETE_NODES))


def group_delete_ancestry(db):
    rows = psql(db, f"""
        SELECT descendant_id, ancestor_id FROM authentik_core_groupancestry
        WHERE descendant_id IN ('{GROUP_DELETE_PIVOT}', '{GROUP_DELETE_CHILD}')
        ORDER BY descendant_id, ancestor_id;
    """)
    return [tuple(row.split("|")) for row in rows.splitlines()]


USER_PATH = "/api/v3/core/users/"
USER_TABLE = "authentik_core_user"
USER_CREATE_CASES = {
    "user create": (201, True),
    "user create full": (201, True),
    "user create with add permission": (201, True),
    "user create missing required fields": (400, True),
    "user create invalid fields": (400, True),
    "user create duplicate username": (400, True),
    "user create internal service account": (400, True),
    "user create no permission": (403, True),
    "user create anonymous": (403, True),
    "user create inactive": (201, False),
    "user create groups": (201, False),
    "user create roles": (201, False),
    "user create null roles": (400, False),
}
USER_DELEGATED_ROLE_PATCH = "user patch roles with delegated change permission"
USER_ROLE_WRITE_CASES = {
    "user patch roles add with duplicates": (200, True),
    "user patch roles no-op reordered": (200, True),
    "user patch roles duplicate retained": (200, True),
    "user patch roles replace": (200, True),
    "user patch roles loses filtered match": (404, False),
    "user patch roles remove": (200, True),
    "user patch roles missing ID": (400, True),
    "user patch roles unsupported mapping": (400, False),
    "user patch roles no permission": (403, True),
    "user patch roles self": (400, False),
    "user patch roles inactive": (200, False),
    "user put roles": (200, False),
    USER_DELEGATED_ROLE_PATCH: (200, False),
}


def grant_user_model_permissions(db, *codenames):
    names = ", ".join(f"'{codename}'" for codename in codenames)
    rows = psql(db, f"""
        INSERT INTO guardian_rolemodelpermission (role_id, permission_id, content_type_id)
        SELECT r.uuid, p.id, c.id FROM authentik_rbac_role r
        CROSS JOIN django_content_type c JOIN auth_permission p ON p.content_type_id = c.id
        WHERE r.name = 'm6-dup-b' AND c.app_label = 'authentik_core' AND c.model = 'user'
          AND p.codename IN ({names})
        RETURNING id;
    """)
    grants = [int(value) for value in rows.splitlines()]
    assert len(grants) == len(codenames), "missing scripted User permission fixture"
    return grants


class UserPasswords:
    """Check the two User saves before substituting a per-user password marker."""

    def __init__(self, report_secret):
        self.report_secret = report_secret
        self.created = {}

    def protected(self, value):
        encoded = json.dumps(value, sort_keys=True).encode()
        digest = hmac.digest(self.report_secret, encoded, 'sha256').hex()
        return f"<redacted user credential {digest}>"

    def remember(self, row, errors):
        password = row.get("password")
        if not isinstance(password, str) or not UNUSABLE_RE.fullmatch(password):
            return False
        protected = self.protected(password)
        if protected in self.created.values():
            errors.append("User save reused an unusable password")
        self.created[row["id"]] = protected
        return True

    def normalize(self, changes, payload, expect_create):
        user_changes = [c for c in changes if c["tbl"] == USER_TABLE]
        errors = []
        if expect_create:
            self.check_create(user_changes, payload, errors)
        elif expect_create is False and user_changes:
            errors.append("rejected User POST changed user rows")
        elif expect_create is None:
            # Existing UserSerializer PATCH and PUT can also replace an
            # empty password, including in the group and entitlement suites.
            for change in user_changes:
                if change["op"] == "UPDATE" and change["old"].get("password") == "":
                    self.remember(change["new"], errors)
        if isinstance(payload, dict):
            for field in ("password", "permissions"):
                if field in payload:
                    errors.append(f"User response exposed {field}")
                    payload[field] = self.protected(payload[field])
        for change in user_changes:
            for side in ("old", "new"):
                row = change[side]
                if row is not None and "password" in row and row["password"] != "":
                    value = self.protected(row["password"])
                    if self.created.get(row.get("id")) == value:
                        value = "<unusable user password>"
                    row["password"] = value
        return errors

    def check_create(self, changes, payload, errors):
        if [c["op"] for c in changes] != ["INSERT", "UPDATE"]:
            errors.append("expected one User insert followed by one update")
            return
        inserted, saved = (c["new"] for c in changes)
        if changes[1]["old"] != inserted or inserted.get("password") != "":
            errors.append("User first save must start with an empty password")
        modified = {key for key in inserted.keys() | saved.keys() if inserted.get(key) != saved.get(key)}
        if modified != {"password", "last_updated"}:
            errors.append("User second save must change password and last_updated only")
        if not self.remember(saved, errors):
            errors.append("User second save did not set an unusable password")
        if not isinstance(payload, dict) or payload.get("pk") != saved.get("id"):
            errors.append("User response did not identify the saved row")
            return
        try:
            second_save = datetime.datetime.fromisoformat(saved["last_updated"])
            first_save = datetime.datetime.fromisoformat(inserted["last_updated"])
            rendered = datetime.datetime.fromisoformat(payload["last_updated"])
            if rendered != second_save or second_save <= first_save:
                errors.append("User response did not render the second save timestamp")
        except (KeyError, TypeError, ValueError):
            errors.append("User save timestamp missing or invalid")


def user_cases():
    """User field and role PATCH, standard POST, and Django fallback cases."""
    base = USER_PATH
    u = base + "{user:m7-user-a}/"
    role_user = base + "{user:m7-user-c}/"
    parent, child, duplicate = "{role:m6-parent}", "{role:m6-child}", "{role:m6-dup-b}"
    return [
        ("user patch name", "PATCH", u, ADMIN, {"name": "M6 Dup é"}, JSON),
        ("user patch blank name", "PATCH", u, ADMIN, {"name": ""}, JSON),
        ("user patch null name", "PATCH", u, ADMIN, {"name": None}, JSON),
        ("user patch email", "PATCH", u, ADMIN, {"email": "  m7.a+x@Example.TEST "}, JSON),
        ("user patch blank email", "PATCH", u, ADMIN, {"email": ""}, JSON),
        ("user patch bad email", "PATCH", u, ADMIN, {"email": "not an email"}, JSON),
        ("user patch email localhost", "PATCH", u, ADMIN, {"email": "root@localhost"}, JSON),
        ("user patch email too long", "PATCH", u, ADMIN, {"email": "a" * 250 + "@b.co"}, JSON),
        ("user patch username", "PATCH", u, ADMIN, {"username": "m8-user-renamed"}, JSON),
        ("user patch username back", "PATCH", base + "{user:m8-user-renamed}/", ADMIN, {"username": "m7-user-a"}, JSON),
        ("user patch duplicate username", "PATCH", u, ADMIN, {"username": "m6-none"}, JSON),
        ("user patch long username", "PATCH", u, ADMIN, {"username": "x" * 151}, JSON),
        ("user patch blank username", "PATCH", u, ADMIN, {"username": " "}, JSON),
        ("user patch attributes", "PATCH", u, ADMIN, {"attributes": {"z": 1, "a": {"b": [None, True]}}}, JSON),
        ("user patch list attributes", "PATCH", u, ADMIN, {"attributes": [1]}, JSON),
        ("user patch path", "PATCH", u, ADMIN, {"path": "users/m8/team"}, JSON),
        ("user patch leading slash path", "PATCH", u, ADMIN, {"path": "/users"}, JSON),
        ("user patch empty segment path", "PATCH", u, ADMIN, {"path": "users//x"}, JSON),
        ("user patch blank path", "PATCH", u, ADMIN, {"path": ""}, JSON),
        ("user patch type", "PATCH", u, ADMIN, {"type": "external"}, JSON),
        ("user patch bad type", "PATCH", u, ADMIN, {"type": "robot"}, JSON),
        ("user patch to internal service account", "PATCH", u, ADMIN, {"type": "internal_service_account"}, JSON),
        ("user patch service account type", "PATCH", base + "{user:m6-service}/", ADMIN, {"type": "internal"}, JSON),
        ("user patch service account name", "PATCH", base + "{user:m6-service}/", ADMIN, {"name": "x"}, JSON),
        ("user patch last_login", "PATCH", u, ADMIN, {"last_login": "2026-01-02T03:04:05.123456+07:00"}, JSON),
        ("user patch null last_login", "PATCH", u, ADMIN, {"last_login": None}, JSON),
        ("user patch bad last_login", "PATCH", u, ADMIN, {"last_login": "yesterday"}, JSON),
        ("user patch is_active true", "PATCH", u, ADMIN, {"is_active": True}, JSON),
        ("user patch include flags", "PATCH", u + "?include_groups=false&include_roles=false", ADMIN, {"name": "M7 User A"}, JSON),
        ("user patch several errors", "PATCH", u, ADMIN, {"username": "", "email": "x", "path": "/", "type": "?"}, JSON),
        ("user patch empty", "PATCH", u, ADMIN, {}, JSON),
        ("user patch no permission", "PATCH", u, "m7-m6-none", {"name": "x"}, JSON),
        ("user patch anonymous", "PATCH", u, None, {"name": "x"}, JSON),
        ("user patch missing", "PATCH", base + "999999/", ADMIN, {}, JSON),
        ("user patch non-integer pk", "PATCH", base + "abc/", ADMIN, {}, JSON),
        ("user patch groups", "PATCH", u, ADMIN, {"groups": []}, JSON),
        ("user patch deactivate", "PATCH", base + "{user:m7-user-b}/", ADMIN, {"is_active": False}, JSON),
        ("user patch roles inactive", "PATCH", base + "{user:m7-user-b}/", ADMIN, {"roles": []}, JSON),
        ("user patch activate", "PATCH", base + "{user:m6-inactive}/", ADMIN, {"is_active": True}, JSON),
        ("user patch internal service account dup", "PATCH", base + "{user:m6-dup}/", ADMIN, {"name": "x"}, JSON),
        ("user patch roles add with duplicates", "PATCH", role_user, ADMIN,
         {"roles": [duplicate, child, parent, duplicate],
          "attributes": {"m7": {"avatar": "https://img.example.test/role-user.png"}}}, JSON),
        ("user patch roles no-op reordered", "PATCH", role_user, ADMIN,
         {"roles": [parent, duplicate, child]}, JSON),
        ("user patch roles duplicate retained", "PATCH", role_user, ADMIN,
         {"roles": [parent, duplicate, child, parent]}, JSON),
        ("user patch roles replace", "PATCH", role_user + "?include_roles=false", ADMIN,
         {"roles": [duplicate, "{role:m6-object}"], "name": "M8 Role User"}, JSON),
        ("user patch roles loses filtered match", "PATCH", role_user + "?roles_by_pk={role:m6-object}", ADMIN,
         {"roles": [duplicate]}, JSON),
        ("user patch roles remove", "PATCH", role_user, ADMIN, {"roles": []}, JSON),
        ("user patch roles missing ID", "PATCH", role_user, ADMIN,
         {"roles": ["00000000-0000-4000-8000-000000000000"]}, JSON),
        ("user patch roles unsupported mapping", "PATCH", role_user, ADMIN, {"roles": {"bad-uuid": True}}, JSON),
        ("user patch roles no permission", "PATCH", role_user, "m7-m6-none", {"roles": [parent]}, JSON),
        ("user patch roles self", "PATCH", base + "{user:akadmin}/", ADMIN, {"roles": None}, JSON),
        ("user put roles", "PUT", role_user, ADMIN,
         {"username": "m7-user-c", "name": "M8 Role User", "roles": [parent]}, JSON),
        (USER_DELEGATED_ROLE_PATCH, "PATCH", role_user, "m7-m6-dup", {"roles": []}, JSON),
        ("user put", "PUT", u, ADMIN, {"username": "m7-user-a", "name": "M7 User A"}, JSON),
        ("user create", "POST", base, ADMIN, {"username": "m8-user-new", "name": "New"}, JSON),
        ("user create full", "POST", base + "?include_groups=false&include_roles=false", ADMIN, {
            "username": "  m8-user-full  ", "name": "", "email": "  m8.user+x@Example.TEST ",
            "is_active": True, "type": "external", "path": "users/m8/staff",
            "last_login": "2026-01-02T03:04:05.123456+07:00",
            "attributes": {"m7": {"avatar": "https://img.example.test/user.png"}, "z": [1, None]},
            "pk": -1, "uuid": "ignored", "date_joined": "ignored", "last_updated": "ignored",
            "password_change_date": "ignored", "is_superuser": True, "password": None,
            "permissions": ["authentik_core.change_user"],
        }, JSON),
        ("user create with add permission", "POST", base, "m7-m6-dup",
         {"username": "m8-user-delegated", "name": "Delegated", "type": "service_account"}, JSON),
        ("user create missing required fields", "POST", base, ADMIN, {}, JSON),
        ("user create invalid fields", "POST", base, ADMIN, {
            "username": " ", "name": None, "email": "invalid email", "path": "users//m8",
            "is_active": "maybe", "type": "unknown", "last_login": "yesterday", "attributes": [1],
        }, JSON),
        ("user create duplicate username", "POST", base, ADMIN, {"username": "m8-user-new", "name": "Duplicate"}, JSON),
        ("user create internal service account", "POST", base, ADMIN,
         {"username": "m8-user-internal-service", "name": "Internal service", "type": "internal_service_account"}, JSON),
        ("user create no permission", "POST", base, "m7-m6-direct", {"username": "m8-user-denied", "name": "Denied"}, JSON),
        ("user create anonymous", "POST", base, None, {"username": "m8-user-anonymous", "name": "Anonymous"}, JSON),
        ("user create inactive", "POST", base, ADMIN,
         {"username": "m8-user-inactive", "name": "Inactive", "is_active": False}, JSON),
        ("user create groups", "POST", base, ADMIN,
         {"username": "m8-user-groups", "name": "Groups", "groups": ["{group:m6-g-parent}"]}, JSON),
        ("user create roles", "POST", base, ADMIN,
         {"username": "m8-user-roles", "name": "Roles", "roles": ["{role:m6-parent}"]}, JSON),
        ("user create null roles", "POST", base, ADMIN,
         {"username": "m8-user-null-roles", "name": "Roles", "roles": None}, JSON),
        ("user delete", "DELETE", base + "{user:m8-user-new}/", ADMIN, None, None),
    ]


def group_relation_cases():
    """Group relation writes, read-only children, and PUT's users default."""
    base = "/api/v3/core/groups/"
    limited = "m7-m6-none"
    perms = [f"authentik_core.{p}_group" for p in ("add", "change", "delete", "view")]
    u1, u2, u3 = "{user:m6-none}", "{user:m6-direct}", "{user:m6-dup}"
    r1, r2 = "{role:m6-parent}", "{role:m6-dup-b}"
    p, c = "{group:m6-g-parent}", "{group:m6-g-child}"
    x = base + "{group:m8-rel-x}/"
    v = base + "{group:m8-rel-v}/"
    member_perm = "authentik_core.add_user_to_group"
    assign = "/api/v3/rbac/permissions/assigned_by_roles/{role:m8-rel-role}/assign/"
    return [
        ("rel role", "POST", "/api/v3/rbac/roles/", ADMIN, {"name": "m8-rel-role"}, JSON),
        ("rel role assign", "POST", assign, ADMIN, {"permissions": perms}, JSON),
        ("rel user role", "PATCH", "/api/v3/core/users/{user:m6-none}/", ADMIN, {"roles": ["{role:m8-rel-role}"]}, JSON),
        ("rel create users", "POST", base, ADMIN, {"name": "m8-rel-x", "users": [u1, u2, u1]}, JSON),
        ("rel create roles", "POST", base, ADMIN, {"name": "m8-rel-y", "roles": [r1, r2]}, JSON),
        ("rel create parents", "POST", base, ADMIN, {"name": "m8-rel-z", "parents": [p]}, JSON),
        ("rel create children", "POST", base, ADMIN, {"name": "m8-rel-w", "children": ["{group:m8-rel-y}"]}, JSON),
        ("rel create everything", "POST", base + "?include_parents=true&include_children=true", ADMIN, {"name": "m8-rel-v", "users": [u3], "roles": [r1], "parents": ["{group:m8-rel-z}"], "children": []}, JSON),
        ("rel create bad users", "POST", base, ADMIN, {"name": "m8-rel-bad", "users": ["x"]}, JSON),
        ("rel create unknown parent", "POST", base, ADMIN, {"name": "m8-rel-bad", "parents": ["00000000-0000-4000-8000-000000000000"]}, JSON),
        ("rel create null roles", "POST", base, ADMIN, {"name": "m8-rel-bad", "roles": None}, JSON),
        ("rel create limited roles", "POST", base, limited, {"name": "m8-rel-bad", "roles": [r1]}, JSON),
        ("rel create limited superuser parent", "POST", base, limited, {"name": "m8-rel-bad", "parents": ["{group:m6-g-super}"]}, JSON),
        ("rel create limited users", "POST", base, limited, {"name": "m8-rel-l", "users": [u1]}, JSON),
        ("rel patch users replace", "PATCH", x, ADMIN, {"users": [u2, u3]}, JSON),
        ("rel patch users clear", "PATCH", x, ADMIN, {"users": []}, JSON),
        ("rel patch users same", "PATCH", v, ADMIN, {"users": [u3]}, JSON),
        ("rel patch users duplicate retained", "PATCH", v, ADMIN, {"users": [u3, u3]}, JSON),
        ("rel patch limited add user", "PATCH", base + "{group:m8-rel-l}/", limited, {"users": [u1, u2]}, JSON),
        ("rel patch limited remove user", "PATCH", base + "{group:m8-rel-l}/", limited, {"users": []}, JSON),
        ("rel patch roles", "PATCH", base + "{group:m8-rel-y}/", ADMIN, {"roles": [r2]}, JSON),
        ("rel patch limited roles", "PATCH", base + "{group:m8-rel-l}/", limited, {"roles": [r1]}, JSON),
        ("rel create inherited superuser", "POST", base, ADMIN, {"name": "m8-rel-inherited", "parents": ["{group:m6-g-super}"]}, JSON),
        ("rel patch limited inherited parent", "PATCH", x, limited, {"parents": ["{group:m8-rel-inherited}"]}, JSON),
        ("rel role assign member permission", "POST", assign, ADMIN, {"permissions": [member_perm]}, JSON),
        ("rel patch limited add allowed", "PATCH", base + "{group:m8-rel-l}/", limited, {"users": [u2]}, JSON),
        ("rel patch limited add inherited superuser", "PATCH", base + "{group:m8-rel-inherited}/", limited, {"users": [u2]}, JSON),
        ("rel patch parents add", "PATCH", x, ADMIN, {"parents": [p, c]}, JSON),
        ("rel patch parents drop", "PATCH", x, ADMIN, {"parents": [c]}, JSON),
        ("rel patch children", "PATCH", base + "{group:m8-rel-w}/", ADMIN, {"children": ["{group:m8-rel-x}", "{group:m8-rel-y}"]}, JSON),
        ("rel patch self parent", "PATCH", x, ADMIN, {"parents": ["{group:m8-rel-x}"]}, JSON),
        ("rel put defaults", "PUT", v + "?include_parents=true&include_children=true", ADMIN, {"name": "m8-rel-v"}, JSON),
        ("rel put missing name", "PUT", v, ADMIN, {"users": [u3]}, JSON),
        ("rel put full", "PUT", x, ADMIN, {"name": "m8-rel-x", "users": [u1], "roles": [r2], "parents": [], "children": []}, JSON),
        ("rel delete with users and roles", "DELETE", x, ADMIN, None, None),
        # Django orders pre_delete signals by node PK. Use one edge for each
        # directional case so random node UUIDs cannot change event order.
        ("rel create for parent delete", "POST", base, ADMIN, {"name": "m8-rel-drop", "parents": [p]}, JSON),
        ("rel delete with parent", "DELETE", base + "{group:m8-rel-drop}/", ADMIN, None, None),
        ("rel attach child", "PATCH", base + "{group:m8-rel-y}/", ADMIN, {"parents": ["{group:m8-rel-w}"]}, JSON),
        ("rel delete with children", "DELETE", base + "{group:m8-rel-w}/", ADMIN, None, None),
        (GROUP_DELETE_DENIED, "DELETE", base + GROUP_DELETE_PIVOT + "/", "m7-m6-direct", None, None),
        (GROUP_DELETE_MULTI, "DELETE", base + GROUP_DELETE_PIVOT + "/", limited, None, None),
        ("rel role delete", "DELETE", "/api/v3/rbac/roles/{role:m8-rel-role}/", ADMIN, None, None),
        (GROUP_RENDER_FALLBACK, "POST", base + "?include_parents=false", ADMIN,
         {"name": "m8-rel-render-fallback", "parents": [GROUP_LARGE_PARENT]}, JSON),
        ("rel create with hidden parent and user", "POST", base + "?include_parents=false", ADMIN,
         {"name": "m8-rel-render-user", "parents": [GROUP_LARGE_PARENT], "users": [u1]}, JSON),
    ]


TOKEN_RUST_CASES = {
    "token create missing identifier": "core_tokens_create",
    "token create invalid slug": "core_tokens_create",
    "token create unknown choice": "core_tokens_create",
    "token create disallowed intent": "core_tokens_create",
    "token create malformed expiry": "core_tokens_create",
    "token create invalid expiring": "core_tokens_create",
    "token create defaults": "core_tokens_create",
    "token create duplicate": "core_tokens_create",
    "token create explicit API": "core_tokens_create",
    "token patch description": "core_tokens_update",
    "token patch empty": "core_tokens_update",
    "token patch null expiry": "core_tokens_update",
    "token patch user change": "core_tokens_update",
    "token patch disallowed intent": "core_tokens_update",
    "token delete default": "core_tokens_destroy",
    "token delete explicit": "core_tokens_destroy",
    "token delete missing": "core_tokens_destroy",
}


def seed_token_avatar_cache(db):
    # Nested UserSerializer falls back to initials with a cached Gravatar
    # outage. Seed it on every stack to avoid network-dependent eligibility.
    # gAWJLg== is base64 of protocol-5 pickle False.
    psql(db, """INSERT INTO django_postgres_cache_cacheentry (cache_key, value, expires)
        VALUES ('public::1:goauthentik.io/lib/avatars/www.gravatar.com/available',
                'gAWJLg==', clock_timestamp() + interval '1 hour')
        ON CONFLICT (cache_key) DO UPDATE SET value = EXCLUDED.value, expires = EXCLUDED.expires;""")


def token_cases():
    """Superuser API-token CRUD, using fixture users and its own token rows."""
    default = "m8-token-default"
    explicit = "m8-token-explicit"
    detail = TOKEN_PATH + default + "/"
    explicit_detail = TOKEN_PATH + explicit + "/"
    other_user = "{user:m6-direct}"
    invalid = {"identifier": "m8-token-invalid"}
    return [
        ("token create missing identifier", "POST", TOKEN_PATH, ADMIN, {}, JSON),
        ("token create invalid slug", "POST", TOKEN_PATH, ADMIN, {"identifier": "invalid slug"}, JSON),
        ("token create unknown choice", "POST", TOKEN_PATH, ADMIN, {**invalid, "intent": "unknown"}, JSON),
        ("token create disallowed intent", "POST", TOKEN_PATH, ADMIN, {**invalid, "intent": "recovery"}, JSON),
        ("token create malformed expiry", "POST", TOKEN_PATH, ADMIN, {**invalid, "expires": "invalid"}, JSON),
        ("token create invalid expiring", "POST", TOKEN_PATH, ADMIN, {**invalid, "expiring": "invalid"}, JSON),
        ("token create defaults", "POST", TOKEN_PATH, ADMIN, {"identifier": default}, JSON),
        ("token create duplicate", "POST", TOKEN_PATH, ADMIN, {"identifier": default}, JSON),
        ("token create explicit API", "POST", TOKEN_PATH, ADMIN,
         {"identifier": explicit, "intent": "api", "user": other_user,
          "expiring": False, "expires": "2000-01-01T00:00:00Z"}, JSON),
        ("token patch description", "PATCH", detail, ADMIN, {"description": "updated"}, JSON),
        ("token patch empty", "PATCH", detail, ADMIN, {}, JSON),
        ("token patch null expiry", "PATCH", explicit_detail, ADMIN, {"expiring": True, "expires": None}, JSON),
        ("token patch user change", "PATCH", detail, ADMIN, {"user": other_user}, JSON),
        ("token patch disallowed intent", "PATCH", detail, ADMIN, {"intent": "verification"}, JSON),
        ("token delete default", "DELETE", detail, ADMIN, None, None),
        ("token delete explicit", "DELETE", explicit_detail, ADMIN, None, None),
        ("token delete missing", "DELETE", detail, ADMIN, None, None),
    ]


OAUTH_CODE_PATH = "/application/o/token/"
OAUTH_CODE_TABLE = "authentik_providers_oauth2_authorizationcode"
OAUTH_ACCESS_TABLE = "authentik_providers_oauth2_accesstoken"
OAUTH_CLIENT = "p2-code-s256"
OAUTH_OTHER_CLIENT = "p2-code-other"
OAUTH_KEY_PREFIX = "batch42-fixture-only-hs256-"
OAUTH_KEY = OAUTH_KEY_PREFIX + OAUTH_CLIENT
OAUTH_BASIC_VALUE = base64.b64encode(f"{OAUTH_CLIENT}:{OAUTH_KEY}".encode("ascii")).decode("ascii")
OAUTH_BASIC_CASE = "oauth2 code Basic plain exchange"
OAUTH_CODE = "p2-fixture-authorization-code-s256"
OAUTH_EXPIRED_CODE = "p2-fixture-authorization-code-expired"
OAUTH_PLAIN_CODE = "p2-fixture-authorization-code-plain"
OAUTH_REDIRECT = "https://p2-rp.example.test/cb"
OAUTH_BAD_REDIRECT = "https://p2-rp.example.test/wrong"
OAUTH_VERIFIER = "p2-fixture-s256-verifier-abcdefghijklmnopqrstuvwxyz"
OAUTH_PLAIN_VERIFIER = "p2-fixture-plain-verifier-abcdefghijklmnopqrstuvwxyz"
OAUTH_SCOPE = "openid email"
OAUTH_NONCE = "p2-fixture-nonce"
OAUTH_AUTH_TIME = datetime.datetime(2025, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
OAUTH_LIFETIME = datetime.timedelta(hours=1)
OAUTH_CODE_CASES = {
    "oauth2 code S256 mismatch": ("invalid_grant", {"code_verifier": "x" + OAUTH_VERIFIER[1:]}),
    "oauth2 code S256 verifier missing": ("invalid_grant", {"code_verifier": None}),
    "oauth2 code expired": ("invalid_grant", {"code": OAUTH_EXPIRED_CODE}),
    "oauth2 code wrong provider": ("invalid_grant", {"client_id": OAUTH_OTHER_CLIENT}),
    "oauth2 code strict redirect mismatch": ("invalid_client", {"redirect_uri": OAUTH_BAD_REDIRECT}),
    "oauth2 code S256 exchange": (None, {}),
    "oauth2 code replay": ("invalid_grant", {}),
    OAUTH_BASIC_CASE: (None, {"code": OAUTH_PLAIN_CODE, "code_verifier": OAUTH_PLAIN_VERIFIER}),
}
OAUTH_CODE_ERRORS = {
    "invalid_grant": (
        "The provided authorization grant or refresh token is invalid, expired, revoked, "
        "does not match the redirection URI used in the authorization request, or was issued to another client"
    ),
    "invalid_client": (
        "Client authentication failed (e.g., unknown client, no client authentication "
        "included, or unsupported authentication method)"
    ),
}


def oauth2_code_cases():
    cases = []
    for name, (_, overrides) in OAUTH_CODE_CASES.items():
        form = {
            "grant_type": "authorization_code", "client_id": OAUTH_CLIENT,
            "redirect_uri": OAUTH_REDIRECT, "code": OAUTH_CODE, "code_verifier": OAUTH_VERIFIER,
            **overrides,
        }
        if name == OAUTH_BASIC_CASE:
            del form["client_id"]
        else:
            form["client_secret"] = OAUTH_KEY_PREFIX + form["client_id"]
        body = urllib.parse.urlencode({k: v for k, v in form.items() if v is not None}).encode("ascii")
        cases.append((name, "POST", OAUTH_CODE_PATH, None, body, "application/x-www-form-urlencoded"))
    return cases


def oauth_b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def oauth_code_fixture(db):
    # Check the disposable key by equality without selecting its value.
    providers = json.loads(psql(db, f"""
        SELECT coalesce(json_object_agg(p.client_id, p.provider_ptr_id), '{{}}'::json)
        FROM authentik_providers_oauth2_oauth2provider p
        JOIN authentik_core_application a ON a.provider_id = p.provider_ptr_id
        WHERE p.client_id IN ('{OAUTH_CLIENT}', '{OAUTH_OTHER_CLIENT}') AND a.slug = p.client_id
          AND p.client_secret = '{OAUTH_KEY_PREFIX}' || p.client_id AND p.client_type = 'confidential'
          AND p.issuer_mode = 'per_provider' AND p.sub_mode = 'user_id'
          AND NOT p.include_claims_in_id_token AND p.access_token_validity = 'hours=1'
          AND p.signing_key_id IS NULL AND p.encryption_key_id IS NULL
          AND p._redirect_uris = '[{{"matching_mode":"strict","url":"{OAUTH_REDIRECT}"}}]'::jsonb;
    """))
    assert set(providers) == {OAUTH_CLIENT, OAUTH_OTHER_CLIENT}, f"{db}: missing or ineligible Batch 42 providers"
    codes = json.loads(psql(db, f"""
        SELECT coalesce(json_object_agg(c.code, to_jsonb(c)), '{{}}'::json) FROM {OAUTH_CODE_TABLE} c
        JOIN authentik_core_user u ON u.id = c.user_id
        WHERE c.code IN ('{OAUTH_CODE}', '{OAUTH_EXPIRED_CODE}', '{OAUTH_PLAIN_CODE}')
          AND c.provider_id = {providers[OAUTH_CLIENT]}
          AND u.username = 'm6-none' AND u.is_active AND c.session_id IS NULL AND c.expiring AND NOT c.revoked
          AND CASE WHEN c.code = '{OAUTH_EXPIRED_CODE}' THEN c.expires < clock_timestamp()
                   ELSE c.expires > clock_timestamp() END;
    """))
    s256_challenge = oauth_b64url(hashlib.sha256(OAUTH_VERIFIER.encode("ascii")).digest())
    expected_challenges = {
        OAUTH_CODE: ("S256", s256_challenge),
        OAUTH_EXPIRED_CODE: ("S256", s256_challenge),
        OAUTH_PLAIN_CODE: ("plain", OAUTH_PLAIN_VERIFIER),
    }
    assert codes.keys() == expected_challenges.keys(), f"{db}: missing or ineligible Batch 42 codes"
    for key, (method, challenge) in expected_challenges.items():
        code = codes[key]
        assert (code["_scope"], code["nonce"], code["code_challenge_method"], code["code_challenge"],
                datetime.datetime.fromisoformat(code["auth_time"])) == (
            OAUTH_SCOPE, OAUTH_NONCE, method, challenge, OAUTH_AUTH_TIME,
        ), f"{db}: unexpected Batch 42 authorization code data"
    return codes


OAUTH_JWT_RE = re.compile(r"[\w-]+\.[\w-]+\.[\w-]+", re.ASCII)


def oauth_hs256_claims(token):
    def decode(part):
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))

    if not isinstance(token, str) or not OAUTH_JWT_RE.fullmatch(token):
        raise ValueError("expected compact JWT")
    header, payload, signature = token.split(".")
    expected = hmac.digest(OAUTH_KEY.encode("ascii"), f"{header}.{payload}".encode("ascii"), "sha256")
    if not hmac.compare_digest(signature, oauth_b64url(expected)):
        raise ValueError("invalid HS256 signature")
    claims = decode(payload)
    if decode(header) != {"alg": "HS256", "typ": "JWT"} or not isinstance(claims, dict):
        raise ValueError("unexpected JWT header or claims")
    return claims


def oauth_redirect_audit_errors(changes, request_id, provider_id):
    tables = ("authentik_events_event", "authentik_tasks_task", "authentik_tasks_tasklog")
    if ([(c["tbl"], c["op"]) for c in changes] != [(table, "INSERT") for table in tables]
            or any(c["old"] is not None or c["new"] is None for c in changes)):
        return ["expected only the redirect audit INSERT, dispatch task INSERT and task log INSERT"]
    event, task, log = (c["new"] for c in changes)
    context = event["context"]
    http = context.get("http_request", {})
    provider = {"app": "authentik_providers_oauth2", "model_name": "oauth2provider",
                "pk": provider_id, "name": OAUTH_CLIENT}
    errors = []
    if (event["action"] != "configuration_error"
            or context.get("message") != "Invalid redirect URI used by provider"
            or context.get("provider") != provider or context.get("redirect_uri") != OAUTH_BAD_REDIRECT
            or context.get("expected") != [{"matching_mode": "strict", "url": OAUTH_REDIRECT}]
            or (http.get("method"), http.get("path"), http.get("request_id")) != ("POST", OAUTH_CODE_PATH, request_id)):
        errors.append("wrong strict redirect audit event")
    event_arg = f"uuid:{uuid.UUID(event['event_uuid'])}"
    if (task["actor_name"] != "authentik.events.tasks.event_trigger_dispatch"
            or not any(isinstance(op, list) and op[1] == event_arg for op in task["message"] or [])):
        errors.append("redirect audit dispatch does not reference its event")
    if (log["task_id"], log["event"], log["log_level"]) != (task["message_id"], "Task has been queued", "info"):
        errors.append("wrong redirect audit task log")
    return errors


def oauth_code_outcome(response, changes, expected_error, code, start, end):
    actual_status, headers, payload = response
    errors = []

    def check(ok, message):
        if not ok:
            errors.append(message)

    check(actual_status == (400 if expected_error else 200), "unexpected OAuth status")
    check(isinstance(payload, dict), "expected OAuth JSON object")
    payload = payload if isinstance(payload, dict) else {}
    fields = {"access_token", "id_token", "refresh_token", "token", "_id_token"}
    rows = [payload] + [row for change in changes for row in (change["old"], change["new"]) if row]
    credentials = {row[k] for row in rows for k in fields if isinstance(row.get(k), str) and row[k]}
    credentials.update((OAUTH_KEY, OAUTH_KEY_PREFIX + OAUTH_OTHER_CLIENT, OAUTH_BASIC_VALUE,
                        OAUTH_PLAIN_CODE, OAUTH_PLAIN_VERIFIER))

    def redact(value):
        if isinstance(value, dict):
            return {redact(k): "<redacted>" if k in fields else redact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [redact(v) for v in value]
        if isinstance(value, str):
            for credential in credentials:
                if value == credential or len(credential) >= 16:
                    value = value.replace(credential, "<redacted>")
            return value
        return value

    safe_payload, safe_changes = redact(payload), redact(changes)
    safe_response = [actual_status, redact(headers), safe_payload]
    if expected_error:
        check(set(payload) == {"error", "error_description", "request_id"}
              and payload.get("error") == expected_error
              and payload.get("error_description") == OAUTH_CODE_ERRORS[expected_error],
              f"expected exact {expected_error} response")
        request_id = payload.get("request_id")
        valid_id = isinstance(request_id, str) and re.fullmatch(r"[0-9a-f]{32}", request_id)
        check(valid_id, "invalid OAuth request_id")
        if valid_id:
            safe_payload["request_id"] = "<request id>"
        if expected_error == "invalid_client":
            errors.extend(oauth_redirect_audit_errors(changes, request_id, code["provider_id"]))
        else:
            check(not changes, "OAuth rejection wrote rows")
        return safe_response, safe_changes, errors

    check(set(payload) == {"access_token", "id_token", "scope", "token_type", "expires_in"}
          and payload.get("scope") == OAUTH_SCOPE and payload.get("token_type") == "Bearer"
          and type(payload.get("expires_in")) is int and payload["expires_in"] == 3600,
          "unexpected OAuth success response fields")
    claims = {}
    for field in ("access_token", "id_token"):
        try:
            claims[field] = oauth_hs256_claims(payload.get(field))
        except ValueError:
            errors.append(f"invalid HS256 {field}")
    expected_ops = [(OAUTH_ACCESS_TABLE, "INSERT"), (OAUTH_CODE_TABLE, "DELETE")]
    if [(c["tbl"], c["op"]) for c in changes] != expected_ops:
        errors.append("expected only AccessToken INSERT then AuthorizationCode DELETE")
        return safe_response, safe_changes, errors
    row = changes[0]["new"]
    check(changes[0]["old"] is None and changes[1]["old"] == code and changes[1]["new"] is None,
          "wrong authorization code deleted")
    check(row.get("token") == payload.get("access_token") and bool(row.get("token")),
          "stored access token differs from response")
    check(all(row.get(k) == code[k] for k in ("provider_id", "user_id", "auth_time", "_scope", "session_id"))
          and row.get("expiring") is True and row.get("revoked") is False,
          "wrong persisted access token grant fields")
    try:
        expiry = datetime.datetime.fromisoformat(row["expires"])
        valid_expiry = start <= expiry - OAUTH_LIFETIME <= end
        exp = int(expiry.timestamp())
    except (KeyError, TypeError, ValueError):
        valid_expiry, exp = False, None
    check(valid_expiry, "stored access token expiry outside request time plus one hour")
    if valid_expiry:
        safe_changes[0]["new"]["expires"] = "<issued + 1h>"
    if len(claims) != 2:
        return safe_response, safe_changes, errors

    id_claims, access_claims = claims["id_token"], claims["access_token"]
    iat, jti, uid = id_claims.get("iat"), id_claims.get("jti"), access_claims.get("uid")
    check(type(iat) is int and int(start.timestamp()) <= iat <= int(end.timestamp()), "invalid JWT iat")
    check(all(isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9]{40}", v) for v in (jti, uid))
          and jti != uid, "invalid JWT jti or uid")
    shared = {
        "iss": f"http://{HOST}/application/o/{OAUTH_CLIENT}/", "sub": str(code["user_id"]),
        "aud": OAUTH_CLIENT, "exp": exp, "iat": iat, "auth_time": int(OAUTH_AUTH_TIME.timestamp()),
        "acr": "goauthentik.io/providers/oauth2/default", "nonce": OAUTH_NONCE, "jti": jti,
    }
    check(id_claims == shared and type(id_claims.get("exp")) is int, "wrong ID token claims")
    check(access_claims == {**shared, "azp": OAUTH_CLIENT, "uid": uid, "scope": OAUTH_SCOPE}
          and type(access_claims.get("exp")) is int and type(access_claims.get("iat")) is int,
          "wrong access token claims")
    stored_expected = {**shared, "amr": None, "c_hash": None, "at_hash": None, "sid": None, "claims": {}}
    try:
        stored = json.loads(row["_id_token"])
    except (KeyError, TypeError, ValueError):
        stored = None
    check(stored == stored_expected and type(stored["exp"]) is int and type(stored["iat"]) is int,
          "wrong stored _id_token claims")
    if not errors:
        normalized = {**shared, "iat": "<issued at>", "exp": "<issued + 1h>", "jti": "<generated jti>"}
        safe_payload["id_token"] = normalized
        safe_payload["access_token"] = {**normalized, "azp": OAUTH_CLIENT, "uid": "<generated uid>", "scope": OAUTH_SCOPE}
        safe_changes[0]["new"]["_id_token"] = {**stored_expected, **normalized}
    return safe_response, safe_changes, errors


# Native issuance on production-shaped providers (populate.py "P2 native
# issuance"): signatures are verified with the stack's own certificate; the
# random and clock-dependent values are checked, then replaced.
PROD_REFRESH_TABLE = "authentik_providers_oauth2_refreshtoken"
RSA_CLIENT = {"client_id": "m8-oidc-rsa", "client_secret": "m8-secret-rsa"}
EC_CLIENT = {"client_id": "p2-prod-ec", "client_secret": "p2-prod-secret-ec"}
RSA_CODE = {**RSA_CLIENT, "grant_type": "authorization_code", "redirect_uri": "https://rp.example.test/cb",
            "code": "p2-prod-code-rsa"}
APP_PASSWORD = {
    **RSA_CLIENT, "client_secret": "unused-in-explicit-fixture", "username": "m6-none",
    "password": "p3-app-password-fixture-live", "scope": "openid",
}
APP_PASSWORD_CLEANUP = {
    "expired_app_password": "p3-app-password-expired-write",
    "issue_after_password_cleanup": "p3-app-password-mixed-expired",
}
GENERATED_GRANTS = {
    "oauth2 generated service user created": ("new", "client_credentials", "issue", "INSERT"),
    "oauth2 generated service user reused": ("new", "client_credentials", "issue", "UPDATE"),
    "oauth2 generated service user preserves profile": ("existing", "password", "issue", "UPDATE"),
    "oauth2 generated service user saved before denial": ("denied", "client_credentials", "invalid_grant", "INSERT"),
    "oauth2 unbound service client denied": ("unbound", "client_credentials", "invalid_grant", None),
    "oauth2 generated user with custom claims uses Django": ("custom", "client_credentials", "issue", "INSERT"),
    "oauth2 generated user with fractional validity uses Django": ("fractional", "client_credentials", "issue", "INSERT"),
}
GENERATED_BASIC_CASE = "oauth2 generated service user reused"
GENERATED_FALLBACK_CASES = {
    "oauth2 generated user with custom claims uses Django",
    "oauth2 generated user with fractional validity uses Django",
}
GENERATED_APP_CACHE = "public::1:goauthentik.io/policies/app_access/batch50_generated_fixture"
GENERATED_ATTRIBUTE = "goauthentik.io/user/generated"
FEDERATED_SOURCE_FALLBACK = "oauth2 mixed source and provider federation uses Django"
FEDERATED_UNICODE_FALLBACK = "oauth2 federated RS256 assertion with nested Unicode claim uses Django redaction"
FEDERATED_GRANTS = {
    "oauth2 federated RS256 assertion": ("rsa", "m8-oidc-rsa", "allow", "client_credentials", "issue"),
    "oauth2 federated ES256 assertion in form secret": ("ec", "p2-prod-ec", "allow", "password", "issue"),
    "oauth2 expired federated assertion": ("expired", "m8-oidc-rsa", "allow", "client_credentials", "invalid_grant"),
    "oauth2 not-yet-valid federated assertion": ("future", "m8-oidc-rsa", "allow", "client_credentials", "invalid_grant"),
    "oauth2 federated assertion denied by app policy": ("rsa", "m8-oidc-rsa", "deny", "client_credentials", "invalid_grant"),
    "oauth2 assertion from untrusted provider": ("rsa", "m8-oidc-rsa", "untrusted", "client_credentials", "invalid_grant"),
    FEDERATED_SOURCE_FALLBACK: ("rsa", "m8-oidc-rsa", "mixed", "client_credentials", "issue"),
    FEDERATED_UNICODE_FALLBACK: ("unicode-claim", "m8-oidc-rsa", "allow", "client_credentials", "issue"),
}
SOURCE_JWT_GRANTS = {
    "oauth2 source JWT creates user with anonymous binding": ("create", "allow", "issue"),
    "oauth2 source JWT reuses user and preserves profile and expiry": ("reuse", "allow", "issue"),
    "oauth2 source JWT denied by ordinary user binding before allocation": ("deny", "deny", "invalid_grant"),
}
SOURCE_JWT_USERNAME = "p3-source-assert-allow-workload"
SOURCE_JWT_PROFILE_EMAIL = "source-profile@example.test"
SOURCE_JWT_EXPIRY = "goauthentik.io/user/expires"
# name -> (form, outcome): "issue", "invalid_grant", "invalid_scope" or "django".
PROD_CODE_CASES = {
    "oauth2 code RS256 session offline exchange": (RSA_CODE, "issue"),
    "oauth2 code RS256 session replay": (RSA_CODE, "invalid_grant"),
    "oauth2 code ES256 UPN claims exchange": (
        {**EC_CLIENT, "grant_type": "authorization_code", "redirect_uri": "https://p2-prod.example.test/cb",
         "code": "p2-prod-code-ec", "code_verifier": OAUTH_VERIFIER}, "issue"),
    "oauth2 refresh RS256 session rotation": (
        {**RSA_CLIENT, "grant_type": "refresh_token", "refresh_token": "p2-prod-refresh-rotate"}, "issue"),
    "oauth2 refresh rotated token replay uses Django audit": (
        {**RSA_CLIENT, "grant_type": "refresh_token", "refresh_token": "p2-prod-refresh-rotate"}, "django"),
    "oauth2 refresh scope without offline_access": (
        {**RSA_CLIENT, "grant_type": "refresh_token", "refresh_token": "p2-prod-refresh-scope",
         "scope": "openid"}, "invalid_scope"),
    "oauth2 refresh scope beyond the grant": (
        {**RSA_CLIENT, "grant_type": "refresh_token", "refresh_token": "p2-prod-refresh-scope",
         "scope": "openid offline_access email"}, "invalid_scope"),
    "oauth2 refresh ES256 within threshold keeps the token": (
        {**EC_CLIENT, "grant_type": "refresh_token", "refresh_token": "p2-prod-refresh-keep",
         "scope": "openid offline_access unknown"}, "issue"),
    # RFC 7009 revocation, compared with the generic normalizer.
    "oauth2 revoke access token": ({**RSA_CLIENT, "token": "p2-revoke-access"}, "revoke"),
    "oauth2 revoke refresh token": ({**RSA_CLIENT, "token": "p2-revoke-refresh"}, "revoke"),
    "oauth2 revoke federated provider's token": ({**EC_CLIENT, "token": "p2-revoke-federated"}, "revoke"),
    "oauth2 revoke unknown token": ({**RSA_CLIENT, "token": "p2-revoke-access"}, "revoke"),
    "oauth2 revoke wrong secret": (
        {"client_id": "m8-oidc-rsa", "client_secret": "nope", "token": "p2-prod-refresh-keep"}, "revoke"),
    "oauth2 revoke without client": ({"token": "p2-prod-refresh-keep"}, "revoke"),
    "oauth2 explicit app password client credentials": ({**APP_PASSWORD, "grant_type": "client_credentials"}, "issue"),
    "oauth2 explicit app password grant": ({**APP_PASSWORD, "grant_type": "password"}, "issue"),
    "oauth2 explicit app password denied by static binding": (
        {**APP_PASSWORD, "grant_type": "password", "client_id": OAUTH_OTHER_CLIENT}, "invalid_grant"),
    "oauth2 expired app password is deleted": (
        {**APP_PASSWORD, "grant_type": "password", "password": "p3-app-password-fixture-expired-write"},
        "expired_app_password"),
    "oauth2 valid app password with expired duplicate": (
        {**APP_PASSWORD, "grant_type": "password", "password": "p3-app-password-fixture-mixed"},
        "issue_after_password_cleanup"),
    **{
        name: ({
            "client_id": f"p3-generated-{case}", "client_secret": f"fixture-client-secret-p3-generated-{case}",
            "grant_type": grant, "scope": "openid",
        }, outcome)
        for name, (case, grant, outcome, _) in GENERATED_GRANTS.items()
    },
    **{
        name: ({
            "client_id": f"p3-assert-{destination}", "grant_type": grant, "scope": "openid",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }, outcome)
        for name, (_, _, destination, grant, outcome) in FEDERATED_GRANTS.items()
    },
    **{
        name: ({
            "client_id": f"p3-source-assert-{destination}", "grant_type": "client_credentials", "scope": "openid",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }, outcome)
        for name, (_, destination, outcome) in SOURCE_JWT_GRANTS.items()
    },
}
OAUTH_REVOKE_PATH = "/application/o/revoke/"


def prod_code_cases():
    return [(name, "POST", OAUTH_REVOKE_PATH if outcome == "revoke" else OAUTH_CODE_PATH, None,
             urllib.parse.urlencode(
                 {**form, "client_id": "unused-fixture-id", "client_secret": "unused-fixture-secret"}
                 if name == GENERATED_BASIC_CASE else form
             ).encode("ascii"), "application/x-www-form-urlencoded")
            for name, (form, outcome) in PROD_CODE_CASES.items()]


def prod_code_key(db, client):
    row = json.loads(psql(db, f"""
        SELECT json_build_object('cert', k.certificate_data, 'kid', k.kid,
                                 'access', p.access_token_validity, 'refresh', p.refresh_token_validity)
        FROM authentik_providers_oauth2_oauth2provider p
        JOIN authentik_crypto_certificatekeypair k ON k.kp_uuid = p.signing_key_id
        WHERE p.client_id = '{client}';
    """))
    return row


def prod_verify_jwt(token, cert_pem, kid):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    def decode(part):
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))

    if not isinstance(token, str) or not OAUTH_JWT_RE.fullmatch(token):
        raise ValueError("expected compact JWT")
    header_b64, payload_b64, signature_b64 = token.split(".")
    header, claims = json.loads(decode(header_b64)), json.loads(decode(payload_b64))
    signature, signed = decode(signature_b64), f"{header_b64}.{payload_b64}".encode("ascii")
    key = x509.load_pem_x509_certificate(cert_pem.encode()).public_key()
    if isinstance(key, rsa.RSAPublicKey):
        algorithm = "RS256"
        key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(key, ec.EllipticCurvePublicKey):
        algorithm, half = "ES256", len(signature) // 2
        if key.curve.name != "secp256r1" or len(signature) != 64:
            raise ValueError("unexpected EC curve or signature length")
        der = encode_dss_signature(int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big"))
        key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
    else:
        raise ValueError("unexpected key type")
    # PyJWT sorts the header; compare the bytes too.
    if header != {"alg": algorithm, "kid": kid, "typ": "JWT"} or decode(header_b64) != json.dumps(
            header, separators=(",", ":"), sort_keys=True).encode():
        raise ValueError("unexpected JWT header")
    return claims


def generated_user_changes(changes, case, first_op, check):
    if first_op is None:
        return [], changes
    saves = [i for i, row in enumerate(changes) if row["tbl"] == "authentik_core_user"]
    check(len(saves) == 2, "expected update_or_create and generated attribute save")
    if len(saves) != 2:
        return [], changes
    before, after = (changes[index] for index in saves)
    first, final = before["new"], after["new"]
    check(before["op"] == first_op and after["op"] == "UPDATE" and first == after["old"],
          "unexpected user save sequence")
    expected = {
        "username": generated_username(case),
        "name": f"Autogenerated user from application Generated {case} (client credentials)",
        "path": f"goauthentik.io/apps/{'p3-existing-application-slug' if case == 'existing' else f'p3-generated-{case}'}",
        "type": "service_account", "is_active": True,
    }
    check(all(final.get(key) == value for key, value in expected.items()), "incorrect service user defaults")
    check(final["attributes"] == {**first["attributes"], GENERATED_ATTRIBUTE: True}, "incorrect generated attribute")
    check(all(first[key] == final[key] for key in first if key not in {"attributes", "last_updated"}),
          "attribute save changed other user fields")
    if before["old"] is None:
        check(first["attributes"] == {} and first["password"] == "", "incorrect new service-user model defaults")
    else:
        previous = before["old"]
        check(all(first[key] == previous[key] for key in first
                  if key not in {"last_login", "name", "path", "type", "last_updated"}),
              "update_or_create overwrote existing user fields")
    return user_save_prefix(changes, saves, check)


def user_save_prefix(changes, saves, check):
    prefix_end = next((i for i in range(saves[-1] + 1, len(changes))
                       if changes[i]["tbl"] not in {"authentik_tasks_task", "authentik_tasks_tasklog",
                                                    "django_postgres_cache_cacheentry"}), len(changes))
    prefix = changes[:prefix_end]
    cache_deletes = [c["old"]["cache_key"] for c in prefix
                     if c["tbl"] == "django_postgres_cache_cacheentry" and c["op"] == "DELETE"]
    check(cache_deletes.count(GENERATED_APP_CACHE) == 1
          and all(key.startswith("public::1:goauthentik.io/policies/app_access/") for key in cache_deletes),
          "expected service-user save to invalidate the seeded application cache")
    sync_actors = {"authentik.providers.scim.tasks.scim_sync_direct_dispatch",
                   "authentik.enterprise.providers.google_workspace.tasks.google_workspace_sync_direct_dispatch"}
    for begin, end in zip(saves, [*saves[1:], prefix_end]):
        actors = [c["new"]["actor_name"] for c in changes[begin + 1:end]
                  if c["tbl"] == "authentik_tasks_task" and c["op"] == "INSERT"]
        check(all(actors.count(actor) == 1 for actor in sync_actors), "missing user sync dispatch after save")
    check(all(c["tbl"] in {"authentik_core_user", "django_postgres_cache_cacheentry",
                           "authentik_tasks_task", "authentik_tasks_tasklog"} for c in prefix),
          "unexpected model audit during service-user save")
    return prefix, changes[prefix_end:]


def source_jwt_fixture(db, marker):
    encoded = psql(db, f"""
        SELECT value FROM django_postgres_cache_cacheentry
        WHERE cache_key = 'public::1:p3-source-assertion-fixture/{marker}';
    """)
    assert encoded, "missing source JWT fixture marker"
    # Inspect the cache pickle without executing it.
    strings = [arg for op, arg, _ in pickletools.genops(base64.b64decode(encoded, validate=True))
               if op.name in {"SHORT_BINUNICODE", "BINUNICODE"}]
    assert len(strings) == 1 and OAUTH_JWT_RE.fullmatch(strings[0]), "invalid source JWT fixture marker"
    assertion, = strings
    part = assertion.split(".")[1]
    return assertion, json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def source_jwt_user_changes(changes, marker, exp, start, end, check):
    saves = [i for i, row in enumerate(changes) if row["tbl"] == USER_TABLE]
    ops = ["INSERT", "UPDATE", "UPDATE"] if marker == "create" else ["UPDATE", "UPDATE"]
    rows = [changes[i] for i in saves]
    if [row["op"] for row in rows] != ops:
        check(False, "incorrect source JWT user save sequence")
        return [], changes

    first, generated = (row["new"] for row in rows[:2])
    check(all(before["new"] == after["old"] for before, after in zip(rows, rows[1:])),
          "source JWT saves did not update the same user in order")
    expected = {
        "username": SOURCE_JWT_USERNAME,
        "name": "Autogenerated user from application p3-source-assert-allow (client credentials JWT)",
        "path": "goauthentik.io/sources/p3-jwt-source",
        "type": "service_account", "is_active": True,
    }
    check(all(first.get(key) == value for key, value in expected.items()), "incorrect source JWT user defaults")
    check(first["last_login"] is not None and start <= datetime.datetime.fromisoformat(first["last_login"]) <= end,
          "source JWT did not update last_login during the request")
    check(generated["attributes"] == {**first["attributes"], GENERATED_ATTRIBUTE: True},
          "incorrect source JWT generated attribute")
    if marker == "create":
        final = rows[-1]["new"]
        check(first["attributes"] == {} and first["password"] == "" and first["email"] == "",
              "incorrect new source JWT user model defaults")
        check(final["attributes"] == {**generated["attributes"], SOURCE_JWT_EXPIRY: exp},
              "source JWT expiry was not saved from the assertion on creation")
    else:
        previous = rows[0]["old"]
        prior_exp = previous["attributes"].get(SOURCE_JWT_EXPIRY)
        check(type(prior_exp) is int and prior_exp != exp, "reuse fixture must have a different original expiry")
        check(previous["email"] == SOURCE_JWT_PROFILE_EMAIL and previous["password"] != ""
              and previous["attributes"].get("keep") == [True, 17], "missing source JWT reuse profile fixture")
        check(all(first[key] == previous[key] for key in first
                  if key not in {"last_login", "name", "path", "type", "last_updated"}),
              "source JWT reuse overwrote the existing profile or expiry")
    check(all(row["new"][key] == first[key] for row in rows[1:] for key in first
              if key not in {"attributes", "last_updated"}), "source JWT attribute save changed other fields")
    return user_save_prefix(changes, saves, check)


def generated_username(case):
    provider = "p3-existing-provider-name" if case == "existing" else f"p3-generated-{case}"
    return f"ak-{provider}-client_credentials"


def prod_code_outcome(db, name, response, changes, start, end, source_claims=None):
    form, outcome = PROD_CODE_CASES[name]
    client = form["client_id"]
    app_password = form["grant_type"] in {"client_credentials", "password"}
    generated = GENERATED_GRANTS.get(name)
    federated = FEDERATED_GRANTS.get(name)
    source_grant = SOURCE_JWT_GRANTS.get(name)
    status, headers, payload = response
    errors = []

    def check(ok, message):
        if not ok:
            errors.append(message)

    cleanup, changes = generated_user_changes(changes, generated[0], generated[3], check) if generated else ([], changes)
    if source_grant and outcome == "issue":
        cleanup, changes = source_jwt_user_changes(changes, source_grant[0], source_claims["exp"], start, end, check)
    if outcome in APP_PASSWORD_CLEANUP:
        removed = [i for i, change in enumerate(changes)
                   if change["tbl"] == "authentik_core_token" and change["op"] == "DELETE"]
        check(len(removed) == 1, "expected one expired app-password row to be deleted")
        if len(removed) == 1:
            cleanup, changes = changes[:removed[0] + 1], changes[removed[0] + 1:]
            check(cleanup[-1]["old"]["identifier"] == APP_PASSWORD_CLEANUP[outcome],
                  "wrong app-password row deleted")
            check(all(c["tbl"] in {"authentik_events_event", "authentik_tasks_task", "authentik_tasks_tasklog"}
                      and c["op"] == "INSERT" for c in cleanup[:-1]), "unexpected cleanup side effects")
        outcome = "issue" if outcome == "issue_after_password_cleanup" else "invalid_grant"

    if outcome != "issue":
        check(status == 400 and isinstance(payload, dict) and payload.get("error") == outcome,
              f"expected {outcome}")
        check(not changes, "rejection wrote rows")
        if isinstance(payload, dict) and "request_id" in payload:
            payload = {**payload, "request_id": "<request id>"}
        return [status, headers, payload], cleanup + changes, errors

    meta = prod_code_key(db, client)
    payload = payload if isinstance(payload, dict) else {}
    check(status == 200, "unexpected OAuth status")
    check(type(payload.get("expires_in")) is int, "expires_in is not an int")
    access, refresh = payload.get("access_token"), payload.get("refresh_token")
    claims = {}
    for field in ("access_token", "id_token"):
        try:
            claims[field] = prod_verify_jwt(payload.get(field), meta["cert"], meta["kid"])
        except Exception as exc:  # noqa: BLE001 - any failure is a finding
            errors.append(f"invalid {field}: {exc}")

    def stamp(value, label):
        check(type(value) is int, f"{label} is not an int")
        return f"<{label}>"

    def scrub(values, where):
        values = dict(values)
        for key in ("jti", "uid"):
            if key in values:
                check(isinstance(values[key], str) and re.fullmatch(r"[A-Za-z0-9]{40}", values[key]),
                      f"{where} {key} is not generate_id(40)")
                values[key] = f"<{key}>"
        if "iat" in values:
            check(type(values["iat"]) is int and int(start.timestamp()) <= values["iat"] <= int(end.timestamp()),
                  f"{where} iat outside the request")
            values["iat"] = "<iat>"
        if app_password and "auth_time" in values:
            check(type(values["auth_time"]) is int and int(start.timestamp()) <= values["auth_time"] <= int(end.timestamp()),
                  f"{where} auth_time outside the request")
            values["auth_time"] = "<auth_time>"
        if "exp" in values:
            values["exp"] = stamp(values["exp"], "exp")
        return values

    safe_payload = {k: v for k, v in payload.items()}
    for field, values in claims.items():
        safe_payload[field] = scrub(values, field)
    if refresh is not None:
        check(isinstance(refresh, str) and re.fullmatch(r"[A-Za-z0-9]{128}", refresh), "refresh token shape")
        safe_payload["refresh_token"] = "<refresh token>"

    tables = [(c["tbl"], c["op"]) for c in changes]
    audit_tables = (
        [("authentik_events_event", "INSERT"), ("authentik_tasks_task", "INSERT"),
         ("authentik_tasks_tasklog", "INSERT")] if app_password else []
    )
    if form["grant_type"] == "authorization_code":
        tail = [(OAUTH_CODE_TABLE, "DELETE")]
    else:
        tail = [(PROD_REFRESH_TABLE, "UPDATE")] if refresh else []
    expected = audit_tables + [(OAUTH_ACCESS_TABLE, "INSERT")] + ([(PROD_REFRESH_TABLE, "INSERT")] if refresh else []) + tail
    check(tables == expected, f"unexpected writes {tables}")
    safe_changes = json.loads(json.dumps(changes))
    if tables == expected:
        if app_password:
            event = safe_changes[0]["new"]
            context = event["context"]
            if source_grant:
                username = SOURCE_JWT_USERNAME
                user_id = next((c["new"]["id"] for c in cleanup if c["tbl"] == USER_TABLE), None)
                args = context.get("auth_method_args") or {}
                source = args.get("source") or {}
                check(context.get("auth_method") == "jwt" and args.get("jwt") == source_claims
                      and (source.get("app"), source.get("model_name"), source.get("name"))
                      == ("authentik_sources_oauth", "oauthsource", "P3 JWT source")
                      and "provider" not in args and context.get("application", {}).get("name") == client,
                      "incorrect source JWT login audit context")
                check(all(values.get("sub") == username for values in claims.values()), "wrong source JWT subject")
                task, log, access_row = (change["new"] for change in safe_changes[1:4])
                event_arg = f"uuid:{uuid.UUID(event['event_uuid'])}"
                check(task["actor_name"] == "authentik.events.tasks.event_trigger_dispatch"
                      and any(isinstance(op, list) and op[1] == event_arg for op in task["message"] or [])
                      and log["task_id"] == task["message_id"], "source JWT login dispatch does not reference its event")
                check(user_id is not None and event["user"]["pk"] == access_row["user_id"] == user_id,
                      "source JWT audit or access token references the wrong user")
            elif federated:
                marker, upstream_provider, _, _, _ = federated
                username = "m6-none"
                args = context.get("auth_method_args", {})
                jwt = args.get("jwt", {})
                check(context.get("auth_method") == "jwt"
                      and args.get("provider", {}).get("name") == upstream_provider
                      and jwt.get("jti") == f"p3-federated-{marker}"
                      and jwt.get("sub") == username
                      and context.get("application", {}).get("name") == client,
                      "incorrect federated login audit context")
                if name == FEDERATED_UNICODE_FALLBACK:
                    check(jwt.get("fixture") == {"S\u0130GNATURE": "********************"},
                          "nested Unicode claim was not redacted in the federated login audit")
                check(all(values.get("sub") == username for values in claims.values()), "wrong federated JWT subject")
            elif generated:
                username = generated_username(generated[0])
                check(context.get("auth_method") == "oauth_client_secret" and "auth_method_args" not in context
                      and context.get("application", {}).get("name") == f"Generated {generated[0]}",
                      "incorrect generated user audit context")
                check(all(values.get("sub") == username for values in claims.values()), "wrong generated JWT subject")
            else:
                username = form["username"]
                credential = "p3-app-password-mixed-live" if cleanup else "p3-app-password-live"
                check(context.get("auth_method") == "token"
                      and context.get("auth_method_args") == {"identifier": credential}
                      and context.get("application", {}).get("name") == client, "incorrect login audit context")
            check(event["action"] == "login" and event["user"]["username"] == username, "incorrect login audit")
            check(refresh is None, "app-password grant has a refresh token")
        at_hash = base64.urlsafe_b64encode(hashlib.sha256(access.encode("ascii")).digest()[:16]).rstrip(b"=").decode()
        for change, (validity, token, label) in zip(
                safe_changes[len(audit_tables):],
                [(meta["access"], access, "access"), (meta["refresh"], refresh, "refresh")]):
            if change["op"] != "INSERT":
                break
            row = change["new"]
            check(row["token"] == token, f"stored {label} token differs from the response")
            row["token"] = f"<{label} token>"
            stored = json.loads(row["_id_token"])
            expires = datetime.datetime.fromisoformat(row["expires"])
            check(stored.get("exp") == int(expires.timestamp()), f"stored {label} exp differs from expires")
            row["expires"] = "<expires>"
            if app_password:
                written = datetime.datetime.fromisoformat(row["auth_time"])
                check(int(written.timestamp()) == stored.get("auth_time"), "stored auth_time differs from the row")
                check(row["session_id"] is None, "app-password grant unexpectedly has a session")
                row["auth_time"] = "<auth_time>"
            if label == "refresh":
                check(stored.get("at_hash") == at_hash, "refresh at_hash is not the access token's")
                stored["at_hash"] = "<at_hash>"
            elif "exp" in claims.get("access_token", {}):
                check(claims["access_token"]["exp"] == int(expires.timestamp()), "access JWT exp differs")
            row["_id_token"] = scrub(stored, f"stored {label}")
            row["id"] = "<pk>"
    return [status, headers, safe_payload], cleanup + safe_changes, errors


def self_test(results):
    """A seeded difference in a case's response or changes must be found;
    otherwise the comparison proves nothing and the run is void."""
    probe = next((r for r in results if r["bucket"] == "equal" and len(r["cand"]["changes"]) >= 2), None) or next(
        (r for r in results if r["bucket"] == "equal" and r["cand"]["changes"]), None
    )
    if probe is None:
        # The coverage RED can have matching data even though Rust declined.
        probe = next((r for r in results if r["case"] in OAUTH_CODE_CASES and r["cand"]["changes"]
                      and r["cand"]["changes"] == r["ref"]["changes"]
                      and r["cand"]["response"] == r["ref"]["response"]), None)
    if probe is None:
        sys.exit("write differential self-test: no case with changes to seed")
    cand = probe["cand"]
    changes = cand["changes"]
    first = json.loads(json.dumps(changes))
    row = first[0]["new"] or first[0]["old"]
    row[next(iter(row))] = "SEEDED"
    text = json.dumps(changes)
    ids = re.findall(r"<id\d+\.\d+>", text)
    seeds = {
        "value": first,
        "dropped row": changes[:-1],
        **({"reordered": changes[::-1]} if len(changes) > 1 else {}),
        "status": None,
    }
    if ids:
        seeds["reference"] = json.loads(text.replace(ids[0], "<id0.0>", 1))
    for name, seeded in seeds.items():
        if name == "status":
            mutated = [cand["response"][0] + 1, *cand["response"][1:]]
            same = mutated == probe["ref"]["response"]
        else:
            same = seeded == probe["ref"]["changes"]
        if same:
            sys.exit(f"write differential self-test: seeded {name} difference not detected")
    print(f"[self-test] {len(seeds)} seeded differences detected on {probe['case']!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default=None)
    ap.add_argument("--only", default=None, help="comma-separated case groups")
    args = ap.parse_args()
    all_groups = groups()
    chosen = args.only.split(",") if args.only else list(all_groups)
    unknown = [g for g in chosen if g not in all_groups]
    if unknown:
        sys.exit(f"unknown groups {unknown}; known: {list(all_groups)}")
    pool = concurrent.futures.ThreadPoolExecutor(len(STACKS))
    known = dict(zip(STACKS, pool.map(lambda db: preexisting(db), (db for _, db in STACKS.values()))))
    norm = {name: Normalizer(known[name]) for name in STACKS}
    background = {name: (set(), set()) for name in STACKS}
    certificate_times = {name: {} for name in STACKS}
    report_secret = os.urandom(32)
    user_passwords = {name: UserPasswords(report_secret) for name in STACKS}
    token_norm = {}
    if "tokens" in chosen:
        length, duration = token_defaults(STACKS["ref"][1])
        fixture_hashes = pool.map(token_fixture_hashes, (db for _, db in STACKS.values()))
        token_norm = {name: TokenNormalizer(norm[name], length, duration, hashes, report_secret)
                      for name, hashes in zip(STACKS, fixture_hashes)}
    oauth_codes = dict(zip(STACKS, pool.map(oauth_code_fixture, (db for _, db in STACKS.values())))) \
        if "oauth2_codes" in chosen else {}
    results, buckets, served = [], {}, 0
    cases = (case for group in chosen for case in all_groups[group])
    for index, (name, method, path, token, body, ctype) in enumerate(cases, start=1):
        for normalizer in norm.values():
            normalizer.begin_case(index)
        token_case = path.startswith(TOKEN_PATH)
        oauth_code_case = OAUTH_CODE_CASES.get(name)
        prod_case = name in PROD_CODE_CASES
        prod_django = prod_case and PROD_CODE_CASES[name][1] == "django"
        prod_cleanup = prod_case and PROD_CODE_CASES[name][1] in APP_PASSWORD_CLEANUP
        prod_revoke = prod_case and PROD_CODE_CASES[name][1] == "revoke"
        source_grant = SOURCE_JWT_GRANTS.get(name)
        oauth_django = oauth_code_case is not None and oauth_code_case[0] == "invalid_client"
        user_create = USER_CREATE_CASES.get(name)
        user_role_write = USER_ROLE_WRITE_CASES.get(name)

        def run(stack):
            base, db = STACKS[stack]
            resolved = resolve(base, path)
            resolved_body = resolve_body(base, body)
            source_claims = None
            if name in FEDERATED_GRANTS:
                marker, _, _, grant, _ = FEDERATED_GRANTS[name]
                assertion = psql(db, f"SELECT token FROM authentik_providers_oauth2_accesstoken "
                                     f"WHERE _scope = 'p3-federated-fixture-{marker}';")
                assert len(assertion.split(".")) == 3, "missing signed fixture assertion"
                field = "client_secret" if grant == "password" else "client_assertion"
                resolved_body = urllib.parse.urlencode({**PROD_CODE_CASES[name][0], field: assertion}).encode("ascii")
            if source_grant:
                marker = source_grant[0]
                assertion, source_claims = source_jwt_fixture(db, marker)
                resolved_body = urllib.parse.urlencode(
                    {**PROD_CODE_CASES[name][0], "client_assertion": assertion},
                ).encode("ascii")
                if marker == "reuse":
                    psql(db, f"""
                        UPDATE authentik_core_user SET email = '{SOURCE_JWT_PROFILE_EMAIL}',
                            password = '!source-profile-fixture',
                            attributes = attributes || jsonb_build_object('keep', jsonb_build_array(true, 17))
                        WHERE username = '{SOURCE_JWT_USERNAME}';
                    """)
            if isinstance(resolved_body, dict):
                fixture = resolved_body.get("certificate_data")
                if fixture in (PUBLIC_RSA_FIXTURE, RSA_FIXTURE_EXTRA_ELEMENT):
                    resolved_body["certificate_data"] = public_rsa_pem(db, fixture)
            if name == GROUP_RENDER_FALLBACK:
                seed_group_render_fallback(db)
                known[stack].add(GROUP_LARGE_PARENT.replace("-", ""))
            if name == GROUP_DELETE_DENIED:
                seed_group_delete(db, known[stack])
            if name == "token create missing identifier":
                seed_token_avatar_cache(db)
            if name == "user create":
                seed_token_avatar_cache(db)
                psql(db, """INSERT INTO django_postgres_cache_cacheentry (cache_key, value, expires)
                    VALUES ('public::1:goauthentik.io/policies/app_access/m8-user-create',
                            'gAWJLg==', clock_timestamp() + interval '1 hour');""")
            grant_ids = []
            if name == "user create with add permission":
                grant_ids = grant_user_model_permissions(db, "add_user")
            elif name == USER_DELEGATED_ROLE_PATCH:
                grant_ids = grant_user_model_permissions(db, "view_user", "change_user")
            if name == CERTIFICATE_OUTPOST_PATCH:
                seed_certificate_outpost_reference(db)
            if name == CERTIFICATE_LEGACY_PATCH:
                seed_certificate_legacy(db)
            if name in GENERATED_GRANTS or source_grant:
                # The read suite may have populated different user-page cache
                # entries under concurrent sessions. Start each write case
                # with the same cache state on its three fixture stacks.
                psql(db, f"""
                    DELETE FROM django_postgres_cache_cacheentry
                    WHERE starts_with(cache_key, 'public::1:goauthentik.io/policies/app_access/');
                    INSERT INTO django_postgres_cache_cacheentry (cache_key, value, expires)
                    VALUES ('{GENERATED_APP_CACHE}', 'gAVOLg==', now() + interval '1 hour')
                    ON CONFLICT (cache_key) DO UPDATE SET expires = EXCLUDED.expires;
                """)
            take_changes(db, background[stack])
            previous_user_id = (int(psql(db, "SELECT last_value FROM authentik_core_user_id_seq;"))
                                if name in GENERATED_FALLBACK_CASES else None)
            user_sequence_sql = "SELECT last_value, is_called FROM authentik_core_user_id_seq;"
            denied_source = source_grant and source_grant[2] == "invalid_grant"
            user_sequence = psql(db, user_sequence_sql) if denied_source else None
            since = time.time() - 2
            start = token_clock(db) if token_case or oauth_code_case or prod_case else None
            try:
                authorization = f"Basic {OAUTH_BASIC_VALUE}" if name == OAUTH_BASIC_CASE else None
                if name == GENERATED_BASIC_CASE:
                    form = PROD_CODE_CASES[name][0]
                    encoded = base64.b64encode(f"{form['client_id']}:{form['client_secret']}".encode("ascii"))
                    authorization = "Basic " + encoded.decode("ascii")
                status, headers, payload = request(
                    base, method, resolved, token, resolved_body, ctype, authorization=authorization,
                )
                end = token_clock(db) if token_case or oauth_code_case or prod_case else None
                changes = take_changes(db, background[stack])
            finally:
                if grant_ids:
                    ids = ", ".join(map(str, grant_ids))
                    psql(db, f"DELETE FROM guardian_rolemodelpermission WHERE id IN ({ids});")
                if name == CERTIFICATE_OUTPOST_PATCH:
                    psql(db, f"""
                        BEGIN;
                        UPDATE authentik_providers_ldap_ldapprovider SET certificate_id = NULL
                        WHERE provider_ptr_id = (SELECT id FROM authentik_core_provider WHERE name = 'm4-ldap');
                        DELETE FROM authentik_outposts_outpost_providers
                        WHERE outpost_id = '{CERTIFICATE_OUTPOST_FIXTURE_PK}';
                        DELETE FROM authentik_outposts_outpost
                        WHERE uuid = '{CERTIFICATE_OUTPOST_FIXTURE_PK}';
                        COMMIT;
                    """)
                if name == CERTIFICATE_LEGACY_PATCH:
                    psql(db, f"DELETE FROM authentik_crypto_certificatekeypair WHERE kp_uuid = '{CERTIFICATE_LEGACY_FIXTURE_PK}';")
            expected_certificate = CERTIFICATE_RUST_CASES.get(name)
            certificate_errors = (
                certificate_patch_invariants(changes, keep_metadata=name == CERTIFICATE_LEGACY_PATCH)
                if status == 200 and (name == CERTIFICATE_LEGACY_PATCH or
                                      (method == "PATCH" and expected_certificate and expected_certificate[0] == 200))
                else []
            )
            if name == CERTIFICATE_OUTPOST_PATCH and not any(
                change["tbl"] == "authentik_tasks_task" and change["op"] == "INSERT"
                and change["new"]["actor_name"] == "authentik.outposts.tasks.outpost_send_update"
                for change in changes
            ):
                certificate_errors.append("expected LDAP outpost update task")
            user_errors = user_passwords[stack].normalize(
                changes, payload if path.startswith(USER_PATH) else None,
                user_create[0] == 201 if user_create else None,
            )
            trace = headers.get(TRACE, [])
            rust = bool(trace)
            headers = {
                k: (["<normalized>"] * len(v) if k in NORMALIZED_HEADERS else v)
                for k, v in headers.items()
                if k not in IGNORED_HEADERS
            }
            response = [status, headers, payload]
            if path.startswith(CERTIFICATE_PATH):
                normalize_certificate_outcome(payload, changes, certificate_times[stack], since, report_secret)
            oauth_errors = []
            if token_case:
                identifier = body.get("identifier") if method == "POST" else path[len(TOKEN_PATH):].rstrip("/")
                response, changes = token_norm[stack].outcome(method, identifier, response, changes, start, end, since)
            elif prod_django or prod_revoke:
                if isinstance(payload, dict) and "request_id" in payload:
                    response = [status, headers, {**payload, "request_id": "<request id>"}]
                response, changes = norm[stack].walk(response, since), norm[stack].walk(changes, since)
            elif prod_case:
                response, changes, oauth_errors = prod_code_outcome(
                    db, name, response, changes, start, end, source_claims,
                )
                if previous_user_id is not None:
                    created_ids = [c["new"]["id"] for c in changes
                                   if c["tbl"] == "authentik_core_user" and c["op"] == "INSERT"]
                    if created_ids != [previous_user_id + 1]:
                        oauth_errors.append("unsupported provider settings consumed an extra user ID before delegation")
                if denied_source and psql(db, user_sequence_sql) != user_sequence:
                    oauth_errors.append("source JWT policy denial allocated a user ID")
                if PROD_CODE_CASES[name][0]["grant_type"] in {"client_credentials", "password"}:
                    response, changes = norm[stack].walk(response, since), norm[stack].walk(changes, since)
            elif oauth_code_case:
                expected_error, overrides = oauth_code_case
                expected_code = oauth_codes[stack][overrides.get("code", OAUTH_CODE)]
                response, changes, oauth_errors = oauth_code_outcome(
                    response, changes, expected_error, expected_code, start, end,
                )
                if oauth_django:
                    changes = norm[stack].walk(changes, since)
            else:
                response, changes = norm[stack].walk(response, since), norm[stack].walk(changes, since)
            result = {"rust": rust, "response": response, "changes": changes}
            if certificate_errors:
                result["certificate_patch_invariants"] = certificate_errors
            if name in GROUP_DELETE_ANCESTRY:
                result["ancestry"] = group_delete_ancestry(db)
            if name in GROUP_DELETE_CASES:
                result["rust_route"] = trace
            if token_case or name in CERTIFICATE_RUST_CASES:
                result["rust_route"] = trace
            if user_create or user_role_write:
                result["rust_route"] = trace
            if user_errors:
                result["user_invariants"] = user_errors
            if oauth_code_case or prod_case:
                result["rust_route"] = trace
                if oauth_errors:
                    result["oauth_code_invariants"] = oauth_errors
            return result

        # The stacks run each case at once; each still sees every case in
        # order, and its own normalizer numbers its fresh values.
        out = dict(zip(STACKS, pool.map(run, STACKS)))
        diffs = [k for k in ("response", "changes") if out["ref"][k] != out["cand"][k]]
        noise = [k for k in ("response", "changes") if out["ref"][k] != out["ref2"][k]]
        bucket = "equal" if not diffs else ("nondeterministic" if set(diffs) <= set(noise) else "different")
        expected_group_status = GROUP_RUST_CASES.get(name)
        if expected_group_status is not None:
            if not out["cand"]["rust"]:
                diffs.append("missing Rust coverage")
            if out["ref"]["response"][0] != expected_group_status:
                diffs.append("unexpected reference status")
            if diffs:
                bucket = "different"
        if name in GROUP_DELETE_CASES:
            status, rust_delete = GROUP_DELETE_CASES[name]
            expected_trace = ["core_groups_destroy"] if rust_delete else []
            if out["cand"]["rust_route"] != expected_trace:
                diffs.append("unexpected Group DELETE route")
            if out["ref"]["response"][0] != status:
                diffs.append("unexpected Group DELETE reference status")
            if name in GROUP_DELETE_ANCESTRY:
                if any(result["ancestry"] != GROUP_DELETE_ANCESTRY[name] for result in out.values()):
                    diffs.append("unexpected group ancestry")
                if noise:
                    diffs.append("fixed Group DELETE fixture differs between references")
            if diffs:
                bucket = "different"
        expected_route = TOKEN_RUST_CASES.get(name)
        if expected_route is not None and (out["cand"]["rust_route"] != [expected_route] or diffs):
            bucket = "different"
            if out["cand"]["rust_route"] != [expected_route]:
                diffs.append(f"expected X-Authentik-Rs: {expected_route}")
        expected_certificate = CERTIFICATE_RUST_CASES.get(name)
        if expected_certificate is not None:
            expected_certificate_status, expected_route = expected_certificate
            if out["cand"]["rust_route"] != [expected_route]:
                diffs.append("missing Rust certificate route coverage")
            if out["ref"]["response"][0] != expected_certificate_status:
                diffs.append("unexpected reference status")
            if diffs:
                bucket = "different"
        if any("certificate_patch_invariants" in result for result in out.values()):
            diffs.append("certificate PATCH invariant")
            bucket = "different"
        if (fallback_status := CERTIFICATE_DJANGO_CASES.get(name)) is not None and (
            out["cand"]["rust"] or out["ref"]["response"][0] != fallback_status or diffs
        ):
            bucket = "different"
            diffs.append("expected equivalent Django certificate fallback")
        if user_create:
            status, rust_create = user_create
            if out["cand"]["rust_route"] != (["core_users_create"] if rust_create else []):
                diffs.append("unexpected User POST route")
            if any(result["response"][0] != status for result in out.values()):
                diffs.append("unexpected User POST status")
            if diffs:
                bucket = "different"
        if user_role_write:
            status, rust_patch = user_role_write
            if out["cand"]["rust_route"] != (["core_users_update"] if rust_patch else []):
                diffs.append("unexpected User roles PATCH route")
            if any(result["response"][0] != status for result in out.values()):
                diffs.append("unexpected User roles PATCH status")
            if diffs:
                bucket = "different"
        if any("user_invariants" in result for result in out.values()):
            diffs.append("User write invariant")
            bucket = "different"
        if oauth_code_case or prod_case:
            if (oauth_django or prod_django or prod_cleanup or name in GENERATED_FALLBACK_CASES
                    or name in {FEDERATED_SOURCE_FALLBACK, FEDERATED_UNICODE_FALLBACK}):
                expected_trace, route_error = [], "expected Django OAuth fallback"
            elif prod_revoke:
                expected_trace, route_error = ["oauth2_revoke"], "expected X-Authentik-Rs: oauth2_revoke"
            else:
                expected_trace, route_error = ["oauth2_token"], "expected X-Authentik-Rs: oauth2_token"
            if out["cand"]["rust_route"] != expected_trace:
                diffs.append(route_error)
            if any("oauth_code_invariants" in result for result in out.values()):
                diffs.append("OAuth authorization code invariant")
            if noise:
                diffs.append("Django references differ after OAuth normalization")
            if diffs:
                bucket = "different"
        buckets[bucket] = buckets.get(bucket, 0) + 1
        served += out["cand"]["rust"]
        results.append({"case": name, "bucket": bucket, "diffs": diffs, "rust": out["cand"]["rust"], **out})
        if bucket == "different":
            print(f"DIFF {name}: {diffs}", flush=True)
    summary = {"cases": len(results), "buckets": buckets, "served_by_rust": served}
    # The report first, so a void run (failed self-test) can still be read.
    if args.report:
        pathlib.Path(args.report).write_text(json.dumps({"summary": summary, "results": results}, indent=1) + "\n")
    self_test(results)
    print(json.dumps(summary))
    sys.exit(1 if buckets.get("different") else 0)


if __name__ == "__main__":
    main()
