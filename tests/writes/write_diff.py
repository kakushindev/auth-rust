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
- `bytea` task messages become `<bytea>`: they embed a random message id and
  timestamp, and tests/events/check_enqueue.py checks them byte for byte.

Standard library only; the databases are read through `docker exec psql`.
"""

import argparse
import concurrent.futures
import datetime
import json
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
STACKS = {
    "ref": ("http://127.0.0.1:29000", "ak-api-ref-db-1"),
    "ref2": ("http://127.0.0.1:29200", "ak-api-ref2-db-1"),
    "cand": ("http://127.0.0.1:29100", "ak-api-cand-db-1"),
}
HOST = "authentik.test"
TRACE = "x-authentik-rs"
ADMIN = "m7-akadmin"
# Per-request values: compared for presence only.
NORMALIZED_HEADERS = {"date", "x-authentik-id", "x-request-id"}
IGNORED_HEADERS = {"server", TRACE}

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
IPC_AGENT = "goauthentik.io/ipc/"


def encode_long(n):
    """`pickle.encode_long`: little-endian two's complement, minimal."""
    return n.to_bytes((n.bit_length() + 8) // 8, "little", signed=True)


def background_rows(changes):
    """Indexes of `changes` that no case request wrote."""
    out = set()
    for i, c in enumerate(changes):
        row = c["new"] or c["old"] or {}
        if any(c["tbl"] == t and prefix in str(row.get("cache_key", "")) for t, prefix in BACKGROUND):
            out.add(i)
    events = {}
    for i, c in enumerate(changes):
        row = c["new"] or {}
        http = ((row.get("context") or {}).get("http_request") or {}) if c["tbl"] == "authentik_events_event" else {}
        if str(http.get("user_agent", "")).startswith(IPC_AGENT):
            out.add(i)
            events[uuid.UUID(row["event_uuid"])] = i
    # `event_trigger_dispatch(event_uuid)`: the pickled UUID's `int`.
    tasks = set()
    for i, c in enumerate(changes):
        row = c["new"] or c["old"] or {}
        if c["tbl"] != "authentik_tasks_task" or not str(row.get("message", "")).startswith("\\x"):
            continue
        message = bytes.fromhex(row["message"][2:])
        if any(encode_long(u.int) in message for u in events):
            out.add(i)
            tasks.add(row["message_id"])
    for i, c in enumerate(changes):
        row = c["new"] or c["old"] or {}
        if c["tbl"] == "authentik_tasks_tasklog" and row.get("task_id") in tasks:
            out.add(i)
    return out


def take_changes(container):
    rows = psql(container, (
        "WITH d AS (DELETE FROM m8cap.changes RETURNING *) "
        "SELECT coalesce(json_agg(json_build_object('tbl', tbl, 'op', op, 'old', old, 'new', new) ORDER BY id), '[]') FROM d;"
    ))
    changes = json.loads(rows.strip() or "[]")
    skip = background_rows(changes)
    return [c for i, c in enumerate(changes) if i not in skip]


def request(base, method, path, token, body, content_type):
    data = None
    headers = {"Accept": "application/json", "Host": HOST}
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers["Content-Type"] = content_type
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    if token:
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

    def placeholder(self, value):
        key = value.lower().replace("-", "")
        if key in self.known:
            return value
        if key not in self.names:
            self.names[key] = f"<id{len(self.names)}>"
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
        if isinstance(value, str):
            return self.text(value, since)
        return value


def resolve(base, path):
    """`{role:NAME}`, `{notification:BODY}` → that row's pk on this stack."""

    def one(m):
        kind, name = m.group(1), m.group(2)
        lookup = {
            "role": "/api/v3/rbac/roles/?name=",
            "notification": "/api/v3/events/notifications/?body=",
            "initial": "/api/v3/rbac/initial_permissions/?name=",
            "app": "/api/v3/core/applications/?slug=",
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
    }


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
    permission, for `validate_is_superuser`'s refusals. Requests naming a
    relation, and `PUT`s, stay with Django (declined here)."""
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


def self_test(results):
    """A seeded difference in a case's response or changes must be found;
    otherwise the comparison proves nothing and the run is void."""
    probe = next((r for r in results if r["bucket"] == "equal" and len(r["cand"]["changes"]) >= 2), None) or next(
        (r for r in results if r["bucket"] == "equal" and r["cand"]["changes"]), None
    )
    if probe is None:
        sys.exit("write differential self-test: no case with changes to seed")
    cand = probe["cand"]
    changes = cand["changes"]
    first = json.loads(json.dumps(changes))
    row = first[0]["new"] or first[0]["old"]
    row[next(iter(row))] = "SEEDED"
    text = json.dumps(changes)
    ids = sorted(set(re.findall(r"<id(\d+)>", text)), key=int)
    seeds = {
        "value": first,
        "dropped row": changes[:-1],
        **({"reordered": changes[::-1]} if len(changes) > 1 else {}),
        "status": None,
    }
    if ids:
        seeds["reference"] = json.loads(text.replace(f"<id{ids[0]}>", f"<id{int(ids[-1]) + 1}>", 1))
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
    results, buckets, served = [], {}, 0
    for name, method, path, token, body, ctype in (c for g in chosen for c in all_groups[g]):
        def run(stack):
            base, db = STACKS[stack]
            resolved = resolve(base, path)
            resolved_body = resolve_body(base, body)
            take_changes(db)
            since = time.time() - 2
            status, headers, payload = request(base, method, resolved, token, resolved_body, ctype)
            changes = take_changes(db)
            rust = TRACE in headers
            headers = {
                k: (["<normalized>"] * len(v) if k in NORMALIZED_HEADERS else v)
                for k, v in headers.items()
                if k not in IGNORED_HEADERS
            }
            return {
                "rust": rust,
                "response": norm[stack].walk([status, headers, payload], since),
                "changes": norm[stack].walk(changes, since),
            }

        # The stacks run each case at once; each still sees every case in
        # order, and its own normalizer numbers its fresh values.
        out = dict(zip(STACKS, pool.map(run, STACKS)))
        diffs = [k for k in ("response", "changes") if out["ref"][k] != out["cand"][k]]
        noise = [k for k in ("response", "changes") if out["ref"][k] != out["ref2"][k]]
        bucket = "equal" if not diffs else ("nondeterministic" if set(diffs) <= set(noise) else "different")
        buckets[bucket] = buckets.get(bucket, 0) + 1
        served += out["cand"]["rust"]
        results.append({"case": name, "bucket": bucket, "diffs": diffs, "rust": out["cand"]["rust"], **out})
        if bucket == "different":
            print(f"DIFF {name}: {diffs}", flush=True)
    self_test(results)
    summary = {"cases": len(results), "buckets": buckets, "served_by_rust": served}
    print(json.dumps(summary))
    if args.report:
        pathlib.Path(args.report).write_text(json.dumps({"summary": summary, "results": results}, indent=1) + "\n")
    sys.exit(1 if buckets.get("different") else 0)


if __name__ == "__main__":
    main()
