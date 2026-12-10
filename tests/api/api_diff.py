#!/usr/bin/env python3
"""M7 read-API differential: the same GET against reference, second
reference (noise floor) and candidate, for every subject token and every
query-parameter edge of each ported endpoint.

Buckets and comparison come from tests/differential/http/harness.py. A case
is only "equal" when status, headers (after the harness's narrow
normalization) and the JSON body match. Every endpoint also gets a check
that the candidate really answered from Rust: tests/api/run.sh starts the
candidate with AUTHENTIK_RS_API_TRACE=1, which adds `X-Authentik-Rs: <route>`
to Rust-served responses; that header is removed before comparison and
counted, so a silent fall-back to Django cannot pass as coverage.
"""

import argparse
import base64
import concurrent.futures
import json
import os
import pathlib
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/differential/http"))
import harness  # noqa: E402

REF = f"http://127.0.0.1:{os.getenv('API_REF_HTTP', '29000')}"
REF2 = f"http://127.0.0.1:{os.getenv('API_REF2_HTTP', '29200')}"
CAND = f"http://127.0.0.1:{os.getenv('API_CAND_HTTP', '29100')}"
TRACE = "x-authentik-rs"

SUBJECTS = [
    "m6-none",
    "m6-direct",
    "m6-grandchild",
    "m6-child-direct",
    "m6-dup",
    "m6-super",
    "m6-super-sub",
    "m6-inactive",
    "m6-inactive-super",
    "m6-service",
    "m6-service-none",
    "m6-broken",
    "akadmin",
]


def admin_get(path):
    status, _, body = harness.fetch(REF, path, "m7-akadmin")
    assert status == 200, (path, status, body[:200])
    return json.loads(body)


def all_results(path):
    sep = "&" if "?" in path else "?"
    return admin_get(f"{path}{sep}page_size=1000")["results"]


def q(**params):
    return "?" + urllib.parse.urlencode(params) if params else ""


def role_cases():
    roles = all_results("/api/v3/rbac/roles/")
    users = {u["username"]: u["pk"] for u in all_results("/api/v3/core/users/?search=m6-")}
    groups = {g["name"]: g["pk"] for g in all_results("/api/v3/core/groups/?search=m6-g")}
    managed = sorted({r.get("managed") for r in roles if r.get("managed")} or {"x"})
    base = "/api/v3/rbac/roles/"
    lists = [
        "",
        q(page=2, page_size=3),
        q(page=0),
        q(page=-1),
        q(page="abc"),
        q(page="last"),
        q(page="2.0"),
        q(page=999),
        q(page_size=0),
        q(page_size=-1),
        q(page_size="abc"),
        q(page_size=" 4"),
        q(page_size=1000000),
        q(page_size=2, page=" 2"),
        q(ordering="-name"),
        q(ordering="pk"),
        q(ordering="-pk"),
        q(ordering="managed"),
        q(ordering="nope"),
        q(ordering="-name,pk"),
        q(ordering=" name , -pk "),
        q(ordering=""),
        q(search="m6"),
        q(search="M6-D"),
        q(search="dup a"),
        q(search="m6,dup"),
        q(search='"m6-dup"'),
        q(search="%"),
        q(search="_"),
        q(search=""),
        q(search="é"),
        q(name="m6-model"),
        q(name="nope"),
        q(name=""),
        q(managed=managed[0]),
        q(managed="bogus"),
        "?managed=" + urllib.parse.quote(managed[0]) + "&managed=bogus",
        q(managed__isnull="true"),
        q(managed__isnull="false"),
        q(managed__isnull="garbage"),
        q(managed__isnull="True"),
        q(managed__isnull="1"),
        q(users=users["m6-direct"]),
        q(users=users["m6-grandchild"], inherited="true"),
        q(users=users["m6-grandchild"], inherited="false"),
        q(users=users["m6-child-direct"], inherited="TRUE"),
        q(users="abc"),
        q(users="1.5"),
        q(users=999999),
        q(users=""),
        q(groups=groups["m6-g-child"]),
        q(groups=groups["m6-g-grandchild"], inherited="true"),
        q(groups="00000000-0000-0000-0000-000000000000"),
        q(groups=""),
        q(search="m6", ordering="-name", page_size=2, page=2),
        q(unknown="1"),
        q(search="a\x00b"),
        q(name="a\x00b"),
        q(groups="a\x00b"),
        q(groups="not-a-uuid"),
        q(groups="{" + groups["m6-g-child"].upper() + "}"),
        q(users="1e0"),
        q(users=" 1 "),
        q(users="Infinity"),
        q(users="NaN"),
        q(users="-1"),
        q(users="99999999999"),
        q(users="1e400"),
        q(users="1e50"),
        q(users="1e51"),
        q(users="-1e400"),
        q(users="100000000000000007629769841091887003294964970946560"),
        q(users="100000000000000007629769841091887003294964970946560.5"),
        q(users="0.0012e3"),
        q(users="1_0"),
        q(users=" "),
        q(managed="None"),
        q(managed="null"),
        q(managed=""),
        "?managed=bogus&users=abc&name=a%00b",
        "?ordering=pk&ordering=-name",
        "?page=2&page=1&page_size=3",
        "?page_size=3&page_size=abc",
        q(search="m7-weird"),
        q(page_size="+3"),
        q(page="\u0663"),
        q(page_size="\u0663"),
        q(inherited="true"),
        "?" + "&".join(["x=1"] * 1001),
    ]
    cases = [(base + suffix) for suffix in lists]
    for role in roles:
        cases.append(f"{base}{role['pk']}/")
    cases += [
        f"{base}{roles[0]['pk'].replace('-', '')}/",
        f"{base}urn:uuid:{roles[0]['pk']}/",
        f"{base}{roles[0]['pk'][:-1]}g/",
        f"{base}{roles[0]['pk']}/{q(users=999999)}",
        f"{base}{roles[0]['pk']}/{q(managed='bogus')}",
        f"{base}00000000-0000-0000-0000-000000000000/",
        f"{base}not-a-uuid/",
        f"{base}{roles[0]['pk']}/{q(search='zzz-no-match')}",
        f"{base}{roles[0]['pk']}/{q(page='abc')}",
        f"{base}{roles[0]['pk'].upper()}/",
    ]
    return cases


def all_pages(path):
    out, page = [], 1
    while True:
        sep = "&" if "?" in path else "?"
        data = admin_get(f"{path}{sep}page_size=100&page={page}")
        out += data["results"]
        if not data["pagination"]["next"]:
            return out
        page += 1


def permission_cases():
    perms = all_pages("/api/v3/rbac/permissions/")
    roles = {r["name"]: r["pk"] for r in all_results("/api/v3/rbac/roles/")}
    total_pages = (len(perms) + 99) // 100
    base = "/api/v3/rbac/permissions/"
    names = {}
    for perm in perms:
        names.setdefault(perm["name"], []).append(perm["id"])
    dup_ids = [i for ids in names.values() if len(ids) > 1 for i in ids]
    lists = [""]
    lists += [q(page_size=100, page=n) for n in range(1, total_pages + 1)]
    lists += [q(page_size=7, page=n) for n in (1, 2, 50, 99, 100)]
    lists += [
        q(page="last", page_size=7),
        q(page_size=1000),
        q(ordering="-name", page_size=100),
        q(ordering="id"),
        q(ordering="-id", page_size=50, page=3),
        q(ordering="codename", page_size=100, page=4),
        q(ordering="content_type__model", page_size=100, page=2),
        q(ordering="-content_type__app_label,id", page_size=100),
        q(ordering="model"),
        q(ordering="app_label_verbose"),
        q(search="view"),
        q(search="can view", page_size=100),
        q(search="authentik_core"),
        q(search="USER"),
        q(search='"Can view"'),
        q(search="token's"),
        q(search="a\x00b"),
        q(codename="view_role"),
        q(codename=" view_role "),
        q(content_type__model="role"),
        q(content_type__app_label="authentik_rbac"),
        q(codename="view_role", content_type__model="role", content_type__app_label="authentik_rbac"),
        q(codename="a\x00b"),
        q(role=roles["m6-model"]),
        q(role=roles["m6-parent"], search="view"),
        q(role="bogus"),
        q(role="00000000-0000-0000-0000-000000000000"),
        q(role=""),
        "?codename=a%00b&role=bogus",
        q(content_type__app_label="auth"),
        q(unknown="1"),
    ]
    cases = [base + suffix for suffix in lists]
    for perm in perms[:5] + perms[-5:]:
        cases.append(f"{base}{perm['id']}/")
    cases += [f"{base}{i}/" for i in dup_ids]
    first = perms[0]["id"]
    cases += [
        f"{base}abc/",
        f"{base}%20{first}/",
        f"{base}+{first}/",
        f"{base}0/",
        f"{base}-1/",
        f"{base}99999999999/",
        f"{base}{first}/{q(role='bogus')}",
        f"{base}{first}/{q(codename='nope')}",
        f"{base}{first}/{q(search='zzz')}",
    ]
    # Viewsets the router registers under this prefix before it.
    cases += [
        "/api/v3/rbac/permissions/roles/",
        "/api/v3/rbac/permissions/assigned_by_roles/",
    ]
    return cases


def initial_permission_cases():
    rows = all_results("/api/v3/rbac/initial_permissions/")
    base = "/api/v3/rbac/initial_permissions/"
    lists = [
        "",
        q(page_size=1, page=2),
        q(page="last", page_size=2),
        q(page=9),
        q(ordering="pk"),
        q(ordering="-pk"),
        q(ordering="-name"),
        q(ordering="role,-pk"),
        q(ordering="permissions"),
        q(ordering="-permissions_obj"),
        q(search="m7"),
        q(search='"initial \\"one"'),
        q(search="initial one"),
        q(search="a\x00b"),
        q(name="m7-initial-many"),
        q(name=" m7-initial-none "),
        q(name="a\x00b"),
        q(name="nope"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [
        f"{base}abc/",
        f"{base}0/",
        f"{base}99999999999/",
        f"{base}{rows[0]['pk']}/{q(ordering='permissions')}",
        f"{base}{rows[0]['pk']}/{q(name='nope')}",
        f"{base}{rows[0]['pk']}/{q(search='a\x00b')}",
    ]
    return cases


def brand_cases():
    base = "/api/v3/core/brands/"
    rows = all_pages(base + "?domain=m7-full.test") + all_pages(base + "?default=true")
    rows += all_pages(base + "?search=m7-")
    full = next(r for r in rows if r["domain"] == "m7-full.test")
    default = next(r for r in rows if r["default"])
    certs = full["client_certificates"]
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        "",
        q(page_size=1),
        q(page_size=1, page=3),
        q(page_size=2, page=3),
        q(page="last", page_size=2),
        q(page=99),
        q(ordering="-domain", page_size=4),
        q(ordering="-domain,branding_title", page_size=4),
        q(ordering="default,-domain", page_size=3),
        q(ordering="branding_title", search="m7"),
        q(ordering="flow_authentication,domain", search="m7"),
        q(ordering="-web_certificate,domain", search="m7"),
        q(ordering="attributes", search="m7"),
        q(ordering="client_certificates"),
        q(ordering="-brand_uuid", search="m7"),
        q(ordering="bogus", search="m7"),
        q(search="m7"),
        q(search="m7 dup"),
        q(search='"m7 dup"'),
        q(search="Self-signed"),
        q(search="internal jwt"),
        q(search="nothing-matches"),
        q(search="a\x00b"),
        q(search="m7", default="false"),
        q(search="m7", client_certificates=certs[0]),
        q(search="Self-signed", web_certificate=certs[0]),
        q(brand_uuid=full["brand_uuid"]),
        q(brand_uuid=full["brand_uuid"].upper()),
        q(brand_uuid="bogus"),
        q(brand_uuid=" "),
        q(domain="m7-dup.test"),
        q(domain=" m7-one.test "),
        q(domain="a\x00b"),
        q(default="true"),
        q(default="True"),
        q(default="2"),
        q(default="1"),
        q(default="maybe"),
        q(default="false", search="m7"),
        q(default="3", search="m7"),
        q(default="0", search="m7"),
        q(default="TRUE"),
        q(default="FaLsE", search="m7"),
        q(branding_title="m7 one"),
        q(branding_logo="/static/m7/logo.svg"),
        q(branding_favicon="/static/m7/favicon.ico"),
        q(branding_default_flow_background="/static/m7/bg.jpg"),
        q(flow_authentication=full["flow_authentication"]),
        q(flow_invalidation=full["flow_invalidation"], domain="m7-full.test"),
        q(flow_user_settings=full["flow_user_settings"], search="m7"),
        q(flow_recovery=missing),
        q(flow_unenrollment="bogus"),
        q(flow_device_code="a\x00b"),
        q(web_certificate=certs[0], search="m7"),
        q(web_certificate=missing),
        q(client_certificates=certs[0]),
        q(client_certificates=certs[-1]),
        q(client_certificates=certs[0].upper()),
        q(client_certificates=missing),
        q(client_certificates="bogus"),
        "?" + urllib.parse.urlencode([("client_certificates", c) for c in certs]),
        "?" + urllib.parse.urlencode([("client_certificates", certs[0])] * 2),
        # Two invalid values: Django reports whichever comes first in a
        # frozenset (per-process hash order), so Rust declines.
        "?" + urllib.parse.urlencode([("client_certificates", certs[0]), ("domain", "m7-one.test")]),
        q(client_certificates=certs[0], page_size=1, page=2),
        q(brand_uuid="bogus", domain="a\x00b", flow_recovery="bogus"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['brand_uuid']}/" for r in rows if r["brand_uuid"] != default["brand_uuid"]]
    cases += [
        f"{base}{default['brand_uuid']}/",
        f"{base}{full['brand_uuid'].upper()}/",
        f"{base}{full['brand_uuid'].replace('-', '')}/",
        f"{base}{missing}/",
        f"{base}bogus/",
        f"{base}current/",
        f"{base}{full['brand_uuid']}/{q(domain='m7-one.test')}",
        f"{base}{full['brand_uuid']}/{q(brand_uuid='bogus')}",
        f"{base}{full['brand_uuid']}/{q(search='nothing-matches')}",
        f"{base}{full['brand_uuid']}/{q(client_certificates=certs[0])}",
    ]
    return cases


def transport_cases():
    base = "/api/v3/events/transports/"
    rows = all_pages(base)
    webhook = next(r for r in rows if r["name"] == "m7-webhook")
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        "",
        q(page_size=2),
        q(page_size=2, page=2),
        q(page="last", page_size=4),
        q(page=0),
        q(ordering="-name"),
        q(ordering="mode,name"),
        q(ordering="-send_once,name"),
        q(ordering="webhook_mapping_body,name"),
        q(ordering="-webhook_mapping_headers,-name"),
        q(ordering="email_subject_prefix,name"),
        q(ordering="email_template,-pk"),
        q(ordering="webhook_url,name"),
        q(ordering="mode_verbose"),
        q(ordering="-pk"),
        q(search="m7"),
        q(search="webhook"),
        q(search="a_b%"),
        q(search="EXAMPLE.test"),
        q(search="m7 slack"),
        q(search="\u00e9"),
        q(search="a\x00b"),
        q(name="m7-local"),
        q(name=" m7-local "),
        q(name="a\x00b"),
        q(mode="email"),
        q(mode="webhook_slack"),
        q(mode=" email"),
        q(mode="EMAIL"),
        q(mode="bogus"),
        q(mode="a\x00b"),
        q(mode=""),
        q(webhook_url="https://slack.example.test/x"),
        q(webhook_url=""),
        q(send_once="true"),
        q(send_once="False"),
        q(send_once="maybe"),
        q(send_once="1"),
        q(send_once="0"),
        q(send_once="2"),
        q(send_once="TRUE"),
        q(mode="bogus", name="a\x00b"),
        q(mode="local", send_once="true"),
        q(search="m7", mode="webhook", ordering="-name"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [
        f"{base}{webhook['pk'].upper()}/",
        f"{base}{missing}/",
        f"{base}bogus/",
        f"{base}{webhook['pk']}/{q(mode='local')}",
        f"{base}{webhook['pk']}/{q(mode='bogus')}",
        f"{base}{webhook['pk']}/used_by/",
    ]
    return cases


def webhook_mapping_cases():
    base = "/api/v3/propertymappings/notification/"
    rows = all_pages(base)
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        "",
        q(page_size=1, page=2),
        q(ordering="-name"),
        q(ordering="expression,-pk"),
        q(ordering="managed"),
        q(search="m7"),
        q(search="HEADERS"),
        q(search="a\x00b"),
        q(name="m7-body"),
        q(name=" m7-body "),
        q(name="a\x00b"),
        q(name="nope"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [f"{base}{missing}/", f"{base}bogus/", f"{base}{rows[0]['pk']}/{q(name='nope')}"]
    return cases


def certificate_cases():
    base = "/api/v3/crypto/certificatekeypairs/"
    rows = all_pages(base)
    rsa = next(r for r in rows if r["name"] == "m7-cert-rsa")
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        "",
        q(page_size=3),
        q(page_size=3, page=2),
        q(page="last", page_size=3),
        q(page="x"),
        q(ordering="-name"),
        q(ordering="cert_expiry,name"),
        q(ordering="-cert_expiry,name"),
        q(ordering="cert_subject,name"),
        q(ordering="key_type,-name"),
        q(ordering="-managed,name"),
        q(ordering="fingerprint_sha1"),
        q(ordering="-fingerprint_sha256"),
        q(ordering="private_key_available"),
        q(ordering="key_data"),
        q(ordering="-pk"),
        q(search="m7"),
        q(search="CERT-E"),
        q(search="bare"),
        q(search="a\x00b"),
        q(name="m7-cert-rsa"),
        q(name=" m7-cert-rsa "),
        q(name="a\x00b"),
        q(managed="m7-managed"),
        q(managed="goauthentik.io/crypto/jwt-managed"),
        q(managed=""),
        q(managed="a\x00b"),
        q(has_key="true"),
        q(has_key="false"),
        q(has_key="1"),
        q(has_key="x"),
        q(key_type="rsa"),
        q(key_type="ed25519"),
        q(key_type="RSA"),
        q(key_type=""),
        q(key_type="bogus"),
        "?" + urllib.parse.urlencode([("key_type", "rsa"), ("key_type", "ec")]),
        "?" + urllib.parse.urlencode([("key_type", "rsa"), ("key_type", "")]),
        "?" + urllib.parse.urlencode([("key_type", "rsa"), ("key_type", "x"), ("key_type", "y")]),
        q(has_key="true", key_type="ec", search="m7"),
        q(name="a\x00b", managed="a\x00b", key_type="y", has_key="x"),
        q(key_type="y", search="a\x00b"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [
        f"{base}{rsa['pk'].upper()}/",
        f"{base}{missing}/",
        f"{base}bogus/",
        f"{base}generate/",
        f"{base}{rsa['pk']}/{q(key_type='ec')}",
        f"{base}{rsa['pk']}/{q(key_type='x')}",
    ]
    return cases


def user_cases():
    base = "/api/v3/core/users/"
    rows = all_pages(base + "?search=m7-user") + all_pages(base + "?search=m6-")
    a = next(r for r in rows if r["username"] == "m7-user-a")
    groups = all_pages("/api/v3/core/groups/?search=m7-group&include_users=false")
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        "",
        q(page_size=1),
        q(search="m7-user"),
        q(search="m7-user", include_groups="false"),
        q(search="m7-user", include_groups="False", include_roles="0"),
        q(search="m7-user", include_roles="TRUE"),
        q(search="m7-user", page_size=2, page=2),
        q(search="m6-", page="last", page_size=3),
        q(search="m6-", ordering="-username"),
        q(search="m6-", ordering="is_active,-pk"),
        q(search="m7-user", ordering="name"),
        q(search="m7-user", ordering="-last_login,username"),
        q(search="m7-user", ordering="type,email,-uuid"),
        q(search="m7-user", ordering="path,password_change_date"),
        q(search="m7-user", ordering="is_superuser"),
        q(search="m7-user", ordering="uid"),
        q(search="m7-user", ordering="groups"),
        q(search="m7-user", ordering="avatar"),
        q(search="m7-user", ordering="attributes"),
        q(search=a["uuid"][:8]),
        q(search="LOVELACE"),
        q(search="a\x00b"),
        q(username="m7-user-a"),
        q(username=" m7-user-a "),
        q(email=""),
        q(name="Ada  Lovelace Byron"),
        q(is_active="true", search="m6-"),
        q(is_active="3", search="m6-"),
        q(is_active="1", search="m6-"),
        q(is_superuser="true"),
        q(is_superuser="false", search="m6-"),
        q(is_superuser="2", search="m7-user"),
        q(groups_by_name="m7-group"),
        q(groups_by_name="m6-g-super-child", search="m7"),
        q(groups_by_name="nope"),
        q(groups_by_name=""),
        q(groups_by_name="a\x00b"),
        "?" + urllib.parse.urlencode([("groups_by_name", "m7-group"), ("groups_by_name", "m6-g-super")]),
        q(groups_by_pk=groups[0]["pk"]) if groups else q(groups_by_pk=missing),
        q(groups_by_pk=missing),
        q(groups_by_pk="bogus"),
        q(roles_by_name="m6-model"),
        q(roles_by_name="nope"),
        q(roles_by_pk=a["roles"][0]),
        q(roles_by_pk="x"),
        q(type="internal", search="m7"),
        q(type="service_account"),
        q(type="bogus"),
        "?" + urllib.parse.urlencode([("type", "internal"), ("type", "external"), ("search", "m")]),
        "?" + urllib.parse.urlencode([("type", "internal"), ("type", "x")]),
        q(last_login__isnull="true", search="m7-user"),
        q(last_login__isnull="false"),
        q(uuid=a["uuid"]),
        q(uuid="nope"),
        q(path="users/m7"),
        q(path_startswith="users/m"),
        q(path_startswith="users_"),
        q(path_startswith="a\x00b"),
        q(date_joined__gt="2020-01-01T00:00:00Z", search="m7"),
        q(attributes='{"m7": {}}'),
        q(date_joined=" "),
        q(username="a\x00b", groups_by_name="nope", type="x", uuid="y"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [
        f"{base}{a['pk']}/{q(include_groups='false', include_roles='false')}",
        f"{base}{a['pk']}/{q(groups_by_name='nope')}",
        f"{base}{a['pk']}/{q(search='zzz')}",
        f"{base}999999/",
        f"{base}abc/",
        f"{base}me/",
        f"{base}paths/",
        f"{base}{a['pk']}/used_by/",
    ]
    return cases


def group_cases():
    base = "/api/v3/core/groups/"
    rows = all_pages(base + "?search=m6-g") + all_pages(base + "?search=m7-group")
    sup = next(r for r in rows if r["name"] == "m6-g-super-child")
    member = all_results("/api/v3/core/users/?search=m6-super")[0]["pk"]
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        "",
        q(search="m6-g"),
        q(search="m6-g", page_size=2, page=2),
        q(search="m6-g", page="last", page_size=2),
        q(search="true"),
        q(search="m6-g", include_users="false"),
        q(search="m6-g", include_users="0", include_children="true"),
        q(search="m6-g", include_parents="TRUE", include_inherited_roles="true"),
        q(search="m6-g", include_children="1", include_parents="yes"),
        q(search="m7", include_inherited_roles="True", include_users="False"),
        q(search="m6-g", ordering="-name"),
        q(search="m6-g", ordering="is_superuser,name"),
        q(search="m6-g", ordering="-pk"),
        q(search="m6-g", ordering="num_pk"),
        q(search="m6-g", ordering="users"),
        q(search="m6-g", ordering="attributes"),
        q(search="a\x00b"),
        q(name="m6-g-super"),
        q(name=" m6-g-super "),
        q(name="a\x00b"),
        q(is_superuser="true"),
        q(is_superuser="3", search="m6"),
        q(is_superuser="1", search="m6"),
        q(members_by_pk=member),
        q(members_by_pk=f" {member}"),
        q(members_by_pk="x"),
        q(members_by_pk=""),
        q(members_by_pk="999999"),
        q(members_by_pk="99999999999"),
        "?" + urllib.parse.urlencode([("members_by_pk", member), ("members_by_pk", member)]),
        q(members_by_username="m6-super"),
        q(members_by_username="m7-user-a", include_inherited_roles="true"),
        q(members_by_username="nope"),
        q(members_by_username=""),
        "?" + urllib.parse.urlencode([("members_by_username", "m7-user-a"), ("members_by_pk", member)]),
        q(attributes='{"g": 1.5}'),
        q(name="a\x00b", members_by_pk="x", members_by_username="nope"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [
        f"{base}{sup['pk']}/{q(include_children='true', include_parents='true', include_inherited_roles='true')}",
        f"{base}{sup['pk']}/{q(include_users='false')}",
        f"{base}{sup['pk']}/{q(name='nope')}",
        f"{base}{sup['pk'].upper()}/",
        f"{base}{missing}/",
        f"{base}bogus/",
        f"{base}{sup['pk']}/used_by/",
    ]
    return cases


def token_cases():
    base = "/api/v3/core/tokens/"
    rows = all_pages(base + "?search=m7-")
    lists = [
        "",
        q(page_size=3),
        q(page_size=3, page=2),
        q(search="m7-m6"),
        q(search="m7", include_groups="false"),
        q(search="m7", include_roles="false", page_size=4),
        q(search="RECOVERY"),
        q(search="akadmin"),
        q(search="a\x00b"),
        q(search="m7", ordering="-identifier"),
        q(search="m7", ordering="user,-pk"),
        q(search="m7", ordering="-expires,identifier"),
        q(search="m7", ordering="intent,expiring,identifier"),
        q(search="m7", ordering="user_obj"),
        q(search="m7", ordering="key"),
        q(identifier="m7-akadmin"),
        q(identifier=" m7-akadmin "),
        q(identifier="a\x00b"),
        q(intent="recovery"),
        q(intent="api", search="m7-m6-s"),
        q(intent="API"),
        q(intent="bogus"),
        q(user__username="akadmin"),
        q(user__username="m6-direct", search="m7"),
        q(user__username="a\x00b"),
        q(description=""),
        q(expiring="true"),
        q(expiring="0", search="m7-m6"),
        q(expiring="2"),
        q(managed="x"),
        q(expires="2020-01-01T00:00:00Z"),
        q(intent="bogus", identifier="a\x00b"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['identifier']}/" for r in rows]
    cases += [
        f"{base}m7-akadmin/{q(include_groups='false', include_roles='false')}",
        f"{base}m7-akadmin/{q(intent='recovery')}",
        f"{base}m7-akadmin/{q(intent='bogus')}",
        f"{base}does-not-exist/",
        f"{base}M7-AKADMIN/",
        f"{base}m7-akadmin/used_by/",
    ]
    return cases


def event_cases():
    base = "/api/v3/events/events/"
    rows = all_pages(base + "?action=custom_m7")
    m7 = {"action": "custom_m7"}
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        q(**m7),
        q(**m7, page_size=1, page=2),
        q(**m7, page="last", page_size=3),
        q(**m7, ordering="created"),
        q(**m7, ordering="-app,created"),
        q(**m7, ordering="client_ip,created"),
        q(**m7, ordering="context"),
        q(**m7, ordering="-user,-created"),
        q(**m7, ordering="brand,created"),
        q(**m7, ordering="-pk"),
        q(**m7, search="m7-ev"),
        q(**m7, search="10.0.0"),
        q(**m7, search="2001:DB8"),
        q(**m7, search="M7.APP.1"),
        q(**m7, search="a\x00b"),
        q(action="CUSTOM_M"),
        q(**m7, client_ip="10.0.0.1"),
        q(**m7, client_ip="10.0.0.9"),
        q(**m7, client_ip="2001:db8::1"),
        q(**m7, client_ip="not-an-ip"),
        q(**m7, username="m7-ev"),
        q(**m7, username="m7-ctx"),
        q(**m7, username="akadmin"),
        q(**m7, context_model_pk="0a1b2c"),
        q(**m7, context_model_pk="0a-1b-2c"),
        q(**m7, context_model_pk="12"),
        q(**m7, context_model_pk=" 1-2 "),
        q(**m7, context_model_name="user"),
        q(**m7, context_model_app="authentik_rbac"),
        q(**m7, context_authorized_app="app-1"),
        q(**m7, brand_name="m7-brand"),
        q(**m7, actions="login"),
        q(actions="custom_", search="custom_m7"),
        q(**m7, actions="bogus"),
        "?" + urllib.parse.urlencode([("action", "custom_m7"), ("actions", "login"), ("actions", "x")]),
        q(**m7, username="a\x00b", actions="bogus", brand_name="a\x00b"),
        q(action="a\x00b"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [
        f"{base}{rows[0]['pk']}/{q(action='nope')}",
        f"{base}{rows[0]['pk']}/{q(actions='bogus')}",
        f"{base}{missing}/",
        f"{base}bogus/",
        f"{base}actions/",
    ]
    return cases


def notification_cases():
    base = "/api/v3/events/notifications/"
    rows = all_pages(base)
    ev = next((r["event"]["pk"] for r in rows if r["event"]), None)
    admin = all_results("/api/v3/core/users/?username=akadmin")[0]["pk"]
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        "",
        q(page_size=1),
        q(page_size=1, page=2),
        q(ordering="body"),
        q(ordering="-severity,body"),
        q(ordering="seen,body"),
        q(ordering="-created"),
        q(ordering="hyperlink,body"),
        q(ordering="event,body"),
        q(ordering="user"),
        q(search="m7"),
        q(search="a\x00b"),
        q(severity="alert"),
        q(severity="ALERT"),
        q(severity="nope"),
        q(body='m7 body 0 "q"'),
        q(body="a\x00b"),
        q(seen="true"),
        q(seen="0"),
        q(seen="3"),
        q(user=admin),
        q(user=f" {admin} "),
        q(user="abc"),
        q(user="999999"),
        q(user="a\x00b"),
        q(event=ev) if ev else q(event=missing),
        q(event=missing),
        q(event="bogus"),
        q(created="2020-01-01"),
        q(severity="nope", user="abc", event="bogus"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [f"{base}{missing}/", f"{base}bogus/", f"{base}mark_all_seen/"]
    return cases


def rule_cases():
    base = "/api/v3/events/rules/"
    rows = all_pages(base)
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        "",
        q(page_size=2, page=2),
        q(search="m7-rule"),
        q(search="m7-group"),
        q(search="authentik Admins"),
        q(search="m7", include_users="false"),
        q(search="m7", include_children="true", include_parents="true"),
        q(search="m7", include_inherited_roles="true"),
        q(search="a\x00b"),
        q(ordering="-name"),
        q(ordering="severity,name"),
        q(ordering="destination_group,name"),
        q(ordering="-destination_event_user,name"),
        q(ordering="transports"),
        q(ordering="destination_group_obj"),
        q(name="m7-rule-a"),
        q(name="a\x00b"),
        q(severity="alert"),
        q(severity="bogus"),
        q(destination_group__name="m7-group"),
        q(destination_group__name=" m7-group ", search="m7"),
        q(destination_group__name="nope", search="m7"),
        q(destination_group__name=" "),
        q(destination_group__name="a\x00b"),
        q(severity="bogus", name="a\x00b", destination_group__name="a\x00b"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pk']}/" for r in rows]
    cases += [
        f"{base}{rows[0]['pk']}/{q(include_users='false')}",
        f"{base}{rows[0]['pk']}/{q(severity='bogus')}",
        f"{base}{missing}/",
        f"{base}bogus/",
    ]
    return cases


def assigned_by_roles_cases():
    base = "/api/v3/rbac/permissions/assigned_by_roles/"
    admin = all_results("/api/v3/core/users/?username=akadmin")[0]["pk"]
    lists = [
        "",
        q(model="authentik_core.user"),
        q(model="authentik_core.user", object_pk=admin),
        q(model="authentik_core.user", object_pk=f" {admin} "),
        q(model="authentik_core.application"),
        q(model="authentik_rbac.initialpermissions", object_pk="1"),
        q(model="authentik_core.user", page_size=1, page=2),
        q(model="authentik_core.user", page_size=50),
        q(model="authentik_core.user", page_size=3),
        q(model="authentik_core.user", ordering="-name"),
        q(model="authentik_core.user", ordering="pk"),
        q(model="authentik_core.user", ordering="role_pk"),
        q(model="authentik_core.user", ordering="roleobjectpermission_set"),
        q(model="authentik_core.user", search="m6-o"),
        q(model="authentik_core.user", search="a\x00b"),
        q(model="AUTHENTIK_CORE.USER"),
        q(model=" authentik_core.user"),
        q(model="authentik_core.nope"),
        q(model="authentik_core.user", object_pk="a\x00b"),
        q(object_pk="1"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}x/", f"{base}x/assign/"]
    return cases


def entitlement_cases():
    base = "/api/v3/core/application_entitlements/"
    rows = all_pages(base + "?search=m7-ent")
    app = rows[0]["app"]
    missing = "00000000-0000-4000-8000-000000000000"
    lists = [
        q(search="m7-ent"),
        q(search="m7-ent", ordering="-name"),
        q(search="m7-ent", ordering="app,name"),
        q(search="m7-ent", ordering="pbm_uuid"),
        q(search="m7-ent", ordering="attributes"),
        q(search="m7-ent", page_size=1, page=2),
        q(search="true"),
        q(search="m4-app"),
        q(search="a\x00b"),
        q(name="m7-ent-same"),
        q(name="m7-ent-solo"),
        q(name="a\x00b"),
        q(pbm_uuid=rows[0]["pbm_uuid"]),
        q(pbm_uuid="bogus"),
        q(app=app),
        q(app=missing),
        q(app="bogus"),
        q(app=app, search="solo"),
        q(name="a\x00b", app="bogus", pbm_uuid="x"),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['pbm_uuid']}/" for r in rows]
    cases += [f"{base}{missing}/", f"{base}bogus/", f"{base}{rows[0]['pbm_uuid']}/{q(name='nope')}"]
    return cases


def flow_cases():
    """P1: `FlowViewSet` list and retrieve (lookup by slug), with the
    prefetched stages and policies."""
    base = "/api/v3/flows/instances/"
    rows = all_pages(base)
    lists = [
        "",
        q(page_size=2),
        q(page_size=3, page=2),
        q(page="last", page_size=4),
        q(page=0),
        q(ordering="-slug"),
        q(ordering="name"),
        q(ordering="-designation,slug"),
        q(ordering="title,-pk"),
        q(ordering="policy_engine_mode,slug"),
        q(ordering="-compatibility_mode,layout,slug"),
        q(ordering="authentication,denied_action,background,slug"),
        q(ordering="policybindingmodel_ptr_id"),
        q(ordering="stages"),
        q(ordering="cache_count"),
        q(ordering="export_url,slug"),
        q(search="default"),
        q(search="authentication"),
        q(search="Welcome"),
        q(search="message_continue"),
        q(search="\u00e9"),
        q(search="a\x00b"),
        q(designation="authentication"),
        q(designation="recovery"),
        q(designation="bogus"),
        q(designation=""),
        q(denied_action="message_continue"),
        q(denied_action="x"),
        q(slug="default-authentication-flow"),
        q(slug=" default-authentication-flow "),
        q(name="nope"),
        q(flow_uuid=rows[0]["pk"]),
        q(flow_uuid="nope"),
        q(flow_uuid=""),
    ]
    cases = [base + suffix for suffix in lists]
    cases += [f"{base}{r['slug']}/" for r in rows]
    cases += [
        f"{base}{rows[0]['slug']}/{q(search='zzz')}",
        f"{base}{rows[0]['slug']}/{q(designation='bogus')}",
        f"{base}does-not-exist/",
        f"{base}cache_info/",
        f"{base}{rows[0]['slug']}/export/",
    ]
    return cases


def oauth2_userinfo_cases():
    """P2: GET with query and bearer tokens (see ENDPOINT_TOKENS)."""
    return [
        "/application/o/userinfo/",
        "/application/o/userinfo/?x=1",
        "/application/o/userinfo/?access_token=m8-at-full",
        "/application/o/userinfo/?access_token=nope",
    ]


def userinfo_form_results():
    path = "/application/o/userinfo/"
    query = path + "?access_token=m8-at-full"
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    origin = {"Origin": "https://rp.example.test"}

    def post(label, body, status, *, url=path, token=None, headers=form, rust=True):
        return run_case("oauth2_userinfo", url, token, method="POST", data=body, extra=headers,
                        expected=(status, rust), label=label)

    return [
        post("valid form token", b"access_token=m8-at-full", 200),
        post("percent-encoded form token", b"access_token=m8%2Dat%2Dfull", 200),
        post("UTF-8 form charset", b"access_token=m8-at-full", 200,
             headers={"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}),
        post("duplicate form tokens use last", b"access_token=nope&access_token=m8-at-full", 200),
        post("bearer takes precedence", b"access_token=nope", 200, token="m8-at-full"),
        post("form takes precedence over query", b"access_token=nope", 401, url=query),
        post("blank form takes precedence over query", b"access_token=", 401, url=query),
        post("query when form token absent", b"ignored=1", 200, url=query),
        post("expired token", b"access_token=m8-at-expired", 401),
        post("openid scope missing", b"access_token=m8-at-noopenid", 403),
        post("revoked token uses Django", b"access_token=m8-at-revoked", 401, rust=False),
        post("unsupported mapping uses Django", b"access_token=m8-at-custom", 200, rust=False),
        post("JSON body uses Django", b'{"access_token":"m8-at-full"}', 401,
             headers={"Content-Type": "application/json"}, rust=False),
        post("form and Origin", b"access_token=m8-at-full", 200, headers={**form, **origin}),
        run_case("oauth2_userinfo", path, "m8-at-full", extra=origin, expected=(200, True),
                 label="bearer and Origin"),
        run_case("oauth2_userinfo", path, None, method="OPTIONS", expected=(200, True),
                 extra={**origin, "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": "Authorization, Content-Type"},
                 label="CORS preflight"),
        run_case("oauth2_userinfo", path, None, method="OPTIONS", expected=(200, True),
                 extra={"Origin": "https://unlisted.example.test:8443"},
                 label="CORS preflight from any origin, no requested headers"),
        run_case("oauth2_userinfo", path, None, method="OPTIONS", expected=(200, True),
                 label="OPTIONS without Origin"),
    ]


def oauth2_token_form_results():
    path = "/application/o/token/"
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    fixture_client = b"client_id=m8-oidc-rsa&client_secret=m8-secret-rsa&"
    refresh = b"grant_type=refresh_token&refresh_token="
    cases = [
        ("client missing", b"grant_type=authorization_code", True),
        ("client unknown", b"client_id=not-a-fixture&grant_type=authorization_code", True),
        ("confidential code client secret invalid", b"client_id=m8-oidc-rsa&grant_type=authorization_code", True),
        ("confidential refresh client secret invalid", b"client_id=m8-oidc-rsa&grant_type=refresh_token", True),
        ("authorization code missing", fixture_client + b"grant_type=authorization_code", True),
        ("refresh token missing", fixture_client + b"grant_type=refresh_token", True),
        ("grant type unknown", fixture_client + b"grant_type=unknown", True),
        ("authorization code lookup uses Django", fixture_client + b"grant_type=authorization_code&code=not-a-code", False),
        ("unknown refresh token", fixture_client + refresh + b"not-a-token", True),
        ("expired refresh token", fixture_client + refresh + b"p2-fixture-refresh-expired", True),
        ("expired refresh token for another provider",
         b"client_id=m8-oidc-ec&client_secret=m8-secret-ec&" + refresh + b"p2-fixture-refresh-expired", True),
        ("revoked refresh token uses Django audit", fixture_client + refresh + b"p2-fixture-refresh-revoked", False),
        ("client credentials unknown user", fixture_client + b"grant_type=client_credentials&username=not-a-user", True),
        ("password grant invalid app password", fixture_client + b"grant_type=password&username=m6-none&password=missing", True),
        ("app password owner mismatch",
         fixture_client + b"grant_type=password&username=m6-child-direct&password=p3-app-password-fixture-live", True),
        ("app password inactive owner",
         fixture_client + b"grant_type=password&username=m6-inactive&password=p3-app-password-fixture-inactive", True),
        ("API token cannot be used as an app password",
         fixture_client + b"grant_type=password&username=m6-none&password=m7-m6-none", True),
        ("expired app password keeps Django deletion",
         fixture_client + b"grant_type=password&username=m6-none&password=p3-app-password-fixture-expired", False),
        ("generated service-user secret mismatch",
         b"client_id=p3-generated-new&client_secret=fixture-wrong-secret&grant_type=client_credentials", False),
        ("client assertion takes precedence over generated service user",
         b"client_id=p3-generated-new&client_secret=fixture-client-secret-p3-generated-new&"
         b"grant_type=client_credentials&client_assertion_type=unsupported", True),
        ("valid assertion type with no assertion",
         b"client_id=p3-assert-allow&grant_type=client_credentials&"
         b"client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer", True),
        ("empty assertion takes precedence over form secret",
         b"client_id=p3-generated-new&client_secret=fixture-client-secret-p3-generated-new&"
         b"grant_type=client_credentials&client_assertion=&"
         b"client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer", True),
    ]
    results = [run_case("oauth2_token", path, None, method="POST", data=body, extra=form,
                        expected=(400, rust), label=label) for label, body, rust in cases]
    results.append(run_case(
        "oauth2_token", path, None, method="POST", data=fixture_client + b"grant_type=refresh_token",
        extra={**form, "Authorization": "Basic not-base64"}, expected=(400, False),
        label="malformed Basic client authentication uses Django",
    ))
    for label, credentials, body in [
        ("Basic client takes precedence over form", b"m8%2Doidc%2Drsa:m8-secret-rsa",
         b"client_id=not-a-fixture&grant_type=refresh_token"),
        ("invalid Basic secret takes precedence over form", b"m8-oidc-rsa:m8+secret-rsa",
         fixture_client + b"grant_type=refresh_token"),
    ]:
        auth = "Basic " + base64.b64encode(credentials).decode("ascii")
        results.append(run_case("oauth2_token", path, None, method="POST", data=body,
                                extra={**form, "Authorization": auth}, expected=(400, True), label=label))
    return results


def oauth2_introspect_form_results():
    path = "/application/o/introspect/"
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    rsa = b"client_id=m8-oidc-rsa&client_secret=m8-secret-rsa&"
    ec = b"client_id=m8-oidc-ec&client_secret=m8-secret-ec&"
    federated = b"client_id=p2-prod-ec&client_secret=p2-prod-secret-ec&"
    cases = [
        ("active access token with claims", rsa + b"token=m8-at-full"),
        ("expired access token", rsa + b"token=m8-at-expired"),
        ("revoked access token", rsa + b"token=m8-at-revoked"),
        ("non-expiring past token", rsa + b"token=m8-at-notexpiring"),
        ("Unicode claims", rsa + b"token=m8-at-unicode"),
        ("another provider's token", rsa + b"token=m8-at-empty"),
        ("null sub", ec + b"token=m8-at-empty"),
        ("revoked refresh token", rsa + b"token=p2-fixture-refresh-revoked"),
        ("live refresh token", rsa + b"token=p2-prod-refresh-keep"),
        ("federated provider's token", federated + b"token=m8-at-full"),
        ("unknown token", rsa + b"token=not-a-token"),
        ("missing token", rsa.rstrip(b"&")),
        ("wrong secret", b"client_id=m8-oidc-rsa&client_secret=nope&token=m8-at-full"),
        ("no client", b"token=m8-at-full"),
        ("unknown client", b"client_id=not-a-fixture&client_secret=x&token=m8-at-full"),
    ]
    results = [run_case("oauth2_introspect", path, None, method="POST", data=body, extra=form,
                        expected=(200, True), label=f"introspect {label}") for label, body in cases]
    auth = "Basic " + base64.b64encode(b"m8-oidc-rsa:m8-secret-rsa").decode("ascii")
    token_path = "/application/o/token/"
    for label, extra in [
        ("token preflight", {"Origin": "https://rp.example.test", "Access-Control-Request-Method": "POST",
                             "Access-Control-Request-Headers": "content-type"}),
        ("token OPTIONS without Origin", {}),
    ]:
        results.append(run_case("oauth2_token", token_path, None, method="OPTIONS", extra=extra,
                                expected=(200, True), label=label))
    results.append(run_case("oauth2_introspect", path, None, method="POST", data=b"token=m8-at-full",
                            extra={**form, "Authorization": auth}, expected=(200, True),
                            label="introspect Basic client"))
    results.append(run_case("oauth2_introspect", path, None, method="GET", expected=(405, False),
                            label="introspect GET uses Django"))
    return results


ENDPOINT_TOKENS = {
    "oauth2_userinfo": [
        "m8-at-full", "m8-at-noprofile", "m8-at-noopenid", "m8-at-expired", "m8-at-notexpiring",
        "m8-at-revoked", "m8-at-empty", "m8-at-custom", "m8-at-entitlements", "m8-at-unicode",
        "Bearer", "bearer  m8-at-full",
    ],
}


def oauth2_discovery_cases():
    """P2: the OIDC discovery document (both URL forms) for every OAuth2
    fixture application, plus applications without an OAuth2 provider and
    unknown slugs (Django's 404 page, declined)."""
    slugs = ["m4-app-0", "m8-oidc-rsa", "m8-oidc-ec", "m8-oidc-hs", "m8-oidc-custom", "m8-oidc-ed", "m4-app-1", "nope"]
    cases = []
    for slug in slugs:
        cases.append(f"/application/o/{slug}/.well-known/openid-configuration")
        cases.append(f"/.well-known/oauth-authorization-server/application/o/{slug}/")
    cases.append("/application/o/m8-oidc-rsa/.well-known/openid-configuration?x=1")
    cases.append("/application/o/bad%20slug/.well-known/openid-configuration")
    cases += [f"/application/o/{slug}/jwks/" for slug in slugs]
    return cases


def application_list_cases():
    """P3: the user library's `ApplicationViewSet.list`."""
    base = "/api/v3/core/applications/"
    return [
        base,
        base + q(page_size=3),
        base + q(page_size=4, page=2),
        base + q(page_size=4, page=99),
        base + q(search="p3"),
        base + q(search="m4 app"),
        base + q(search="example.test"),
        base + q(ordering="-slug"),
        base + q(ordering="group,-name"),
        base + q(ordering="provider"),
        base + q(group="m4"),
        base + q(slug="p3-open"),
        base + q(only_with_launch_url="true"),
        base + q(only_with_launch_url="TRUE", page_size=5),
        base + q(superuser_full_list="true"),
        base + q(for_user="1"),
        base + q(search="p3", page_size=3, page=2),
        base + q(search="p3-group"),
    ]


def application_list_results():
    """Exercise cold and warm caches, static/dynamic policy and explicit launch."""
    base = "/api/v3/core/applications/"
    token = "m7-m6-none"
    return [
        run_case("core_applications", base + params, token, label=label, expected=(200, native))
        for params, label, native in (
            (q(slug="p3-open", page_size=1), "application list cold cache", False),
            # The legacy cache key omits the filter, so this page still contains p3-open.
            (q(slug="p3-user", page_size=1), "application list warm cache", True),
            (q(search="p3-user", slug="p3-user"), "application list static search", True),
            (q(search="p3-policy", slug="p3-policy"), "application list policy search", False),
            (q(search="p3-explicit-launch"), "application list explicit launch URL", True),
        )
    ]


def check_access_cases():
    """P3: `ApplicationViewSet.check_access` over the static-binding
    applications, for every token."""
    base = "/api/v3/core/applications/"
    slugs = ["p3-open", "p3-group-parent", "p3-group-child-negate", "p3-user", "p3-user-negate",
             "p3-all", "p3-any-mixed", "p3-all-negate", "p3-disabled", "p3-policy", "not-an-app"]
    return [f"{base}{slug}/check_access/" for slug in slugs] + [
        f"{base}p3-user/check_access/?for_user=1",
        f"{base}a.b/check_access/",
    ]


def check_access_policy_results():
    base = "/api/v3/core/applications/"
    return [
        run_case("core_applications_check_access", f"{base}{slug}/check_access/", "m7-m6-none",
                 label=label, expected=(200, native))
        for slug, label, native in (
            ("p3-disabled", "check_access disabled binding", True),
            ("p3-policy", "check_access enabled dynamic binding", False),
        )
    ]


def reputation_policy_results(only):
    """Refresh Django's per-binding result via check_access, then use its warm cache."""
    base = "/api/v3/core/applications/"
    token = "m7-m6-none"
    results = []
    apps = not only or "core_applications" in only.split(",")
    check_access = not only or "core_applications_check_access" in only.split(",")
    if not (apps or check_access):
        return results
    user = admin_get("/api/v3/core/users/" + q(username="m6-none"))["results"][0]["pk"]
    for variant, passing in (
        ("pass", True), ("deny", False), ("negate", True), ("mixed-all", False), ("mixed-any", True),
        ("ip", True), ("ip-miss", False), ("both", False), ("unfiltered", True), ("audit", True),
    ):
        slug = f"p3-reputation-{variant}"
        path = base + q(search=slug, slug=slug)
        fixture_ip = {"X-Forwarded-For": "192.0.2.42"}
        other_ip = {"X-Forwarded-For": "192.0.2.43"}
        evaluate_headers = other_ip if variant == "ip-miss" else fixture_ip
        # With the other IP, a fresh evaluation of the IP-only policy denies
        # access. Returning the allowed app proves the cached result was used.
        hit_headers = other_ip if variant == "ip" else evaluate_headers
        slugs = [slug] if passing else []
        if apps and (variant == "pass" or not check_access):
            results.append(run_case("core_applications", path, token, extra=evaluate_headers,
                                    label=f"reputation {variant} cold list", expected=(200, False),
                                    expected_slugs=slugs))
            # This cache entry came from Django on all three stacks.
            results.append(run_case("core_applications", path, token, extra=hit_headers,
                                    label=f"reputation {variant} Django-written cache", expected=(200, True),
                                    expected_slugs=slugs))
        if check_access:
            results.append(run_case("core_applications_check_access", f"{base}{slug}/check_access/", token,
                                    extra=evaluate_headers,
                                    label=f"reputation {variant} check_access", expected=(200, variant != "audit"),
                                    expected_json={"passing": passing, "messages": [], "log_messages": []}))
        if apps:
            results.append(run_case("core_applications", path, token, extra=hit_headers,
                                    label=f"reputation {variant} warm list", expected=(200, True), expected_slugs=slugs))
            results.append(run_case("core_applications", base + q(search=slug, slug=slug, for_user=user),
                                    "m7-akadmin", extra=hit_headers, label=f"reputation {variant} Django reads cache",
                                    expected=(200, False), expected_slugs=slugs))
    return results


def page_load_cases():
    """P1 page-load reads: the current brand and the root config, with
    query strings the views ignore."""
    return [
        "/api/v3/core/brands/current/",
        "/api/v3/core/brands/current/?ordering=x",
        "/api/v3/root/config/",
        "/api/v3/root/config/?format=json",
    ]


ENDPOINTS = {
    "page_load": page_load_cases,
    "core_applications_check_access": check_access_cases,
    "core_applications": application_list_cases,
    "oauth2_discovery": oauth2_discovery_cases,
    "oauth2_userinfo": oauth2_userinfo_cases,
    "flows_instances": flow_cases,
    "rbac_roles": role_cases,
    "rbac_permissions": permission_cases,
    "rbac_initial_permissions": initial_permission_cases,
    "core_brands": brand_cases,
    "events_transports": transport_cases,
    "propertymappings_notification": webhook_mapping_cases,
    "crypto_certificatekeypairs": certificate_cases,
    "core_users": user_cases,
    "core_groups": group_cases,
    "core_tokens": token_cases,
    "events_events": event_cases,
    "events_notifications": notification_cases,
    "events_rules": rule_cases,
    "rbac_permissions_assigned_by_roles": assigned_by_roles_cases,
    "core_application_entitlements": entitlement_cases,
}


def strip_trace(response):
    status, headers, body = response
    headers = {k: v for k, v in headers.items() if k != TRACE}
    return status, headers, body


# Session and CSRF variants (M8): a label instead of a token. Their cookie
# values come from sessions.py through $API_SESSIONS.
SESSIONS = json.loads(pathlib.Path(os.environ["API_SESSIONS"]).read_text()) if os.environ.get("API_SESSIONS") else {}
VARIANTS = {
    **{f"cookie:{k}": (None, f"authentik_session={v}") for k, v in SESSIONS.items()},
    **(
        {
            "cookie+bearer:session-plain+m7-akadmin": ("m7-akadmin", f"authentik_session={SESSIONS['session-plain']}"),
            "cookie+bearer:session-moved-bearer+m7-akadmin": (
                "m7-akadmin",
                f"authentik_session={SESSIONS['session-moved-bearer']}",
            ),
        }
        if SESSIONS
        else {}
    ),
    "csrf:valid": ("m7-akadmin", "authentik_csrf=" + "a" * 32),
    "csrf:invalid": ("m7-akadmin", "authentik_csrf=not-valid!"),
}
# Accept-Language headers as browsers send them: Django resolves the first to
# `id` (its own and DRF's messages are translated), the second to `en`, the
# third to `de`, which Rust leaves to Django.
LANGUAGES = {
    "lang:id": ("m7-akadmin", "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7"),
    "lang:id-none": ("m7-m6-none", "id"),
    "lang:en-id": ("m7-akadmin", "en-US,en;q=0.9,id;q=0.8"),
    "lang:de": ("m7-akadmin", "de,en;q=0.5"),
}


def fetch(base, path, token, method="GET", data=None, extra=None):
    if token in VARIANTS:
        token, cookie = VARIANTS[token]
        extra = {**(extra or {}), "Cookie": cookie}
    elif token in LANGUAGES:
        token, language = LANGUAGES[token]
        extra = {**(extra or {}), "Accept-Language": language}
    return harness.fetch(base, path, token, method=method, data=data, extra=extra)


def without_policy_diagnostics(response):
    """Compare the verdict separately from Django's process-wide log capture."""
    status, headers, wire = response
    if status != 200:
        return None
    try:
        body = json.loads(harness.decoded_body(headers, wire))
    except ValueError:
        return None
    if not isinstance(body, dict) or not isinstance(body.get("log_messages"), list):
        return None
    log_fields = {"timestamp", "log_level", "logger", "event", "attributes"}
    if any(not isinstance(log, dict) or set(log) != log_fields for log in body["log_messages"]):
        return None
    body["log_messages"] = []
    headers = {key: value for key, value in headers.items() if key not in {"content-encoding", "content-length"}}
    return status, headers, json.dumps(body).encode()


# The three stacks are asked at once. Each stack still receives every
# token's requests one after another in suite order (a case finishes on all
# three before the token's next case starts), so what each stack sees is
# the sequential run's; only the waiting overlaps. API_CASE_SERIAL=1 asks
# them one after another, as before (for checking that both decide alike).
FETCHERS = concurrent.futures.ThreadPoolExecutor(max_workers=64)


def run_case(name, path, token, *, method="GET", data=None, extra=None, expected=None, label=None,
             expected_json=None, expected_slugs=None):
    """One case: the same request to the three stacks, then the buckets."""
    if os.environ.get("API_CASE_SERIAL"):
        ref, ref2, cand = (fetch(base, path, token, method, data, extra) for base in (REF, REF2, CAND))
    else:
        futures = [FETCHERS.submit(fetch, base, path, token, method, data, extra) for base in (REF, REF2, CAND)]
        ref, ref2, cand = (future.result() for future in futures)
    rust = TRACE in cand[1]
    cand = strip_trace(cand)
    diffs = harness.compare(ref, cand)
    noise_kinds = {harness.kind(d) for d in harness.compare(ref, ref2)}
    if not diffs:
        bucket = "equal"
    elif name == "core_applications_check_access" and not rust and (
        all(clean := [without_policy_diagnostics(r) for r in (ref, ref2, cand)])
        and not any(harness.compare(clean[0], other) for other in clean[1:])
    ):
        # Keep the original differences in the report. Only diagnostics can vary here.
        bucket = "nondeterministic"
    elif all(harness.kind(d) in noise_kinds for d in diffs):
        bucket = "nondeterministic"
    else:
        bucket = "different"
    if expected is not None:
        status, rust_expected = expected
        if any(response[0] != status for response in (ref, ref2, cand)):
            diffs.append(f"expected {method} status {status}")
            bucket = "different"
        if rust != rust_expected:
            diffs.append(f"expected {method} {'Rust' if rust_expected else 'Django'} route")
            bucket = "different"
    if expected_json is not None or expected_slugs is not None:
        try:
            payloads = [json.loads(harness.decoded_body(headers, wire)) for _, headers, wire in (ref, ref2, cand)]
            if expected_slugs is not None:
                payloads = [[app["slug"] for app in body["results"]] for body in payloads]
        except (ValueError, TypeError, KeyError):
            payloads = None
        if payloads != [expected_json if expected_slugs is None else expected_slugs] * 3:
            diffs.append("unexpected policy response or application slugs")
            bucket = "different"
    if bucket == "different":
        print(f"DIFF {label or token} {method} {path}: " + "; ".join(diffs)[:600], flush=True)
    return {
        "endpoint": name,
        "path": path,
        "token": token,
        "status": ref[0],
        "rust": rust,
        "bucket": bucket,
        "diffs": diffs,
        **({"method": method, "case": label} if label else {}),
    }


def run_token(token, work):
    """Every case of one token, in suite order. Within a token the order is
    the sequential run's: a token's own side effects (Django deletes an
    expired token on first use) happen at the same point on every stack."""
    return [(index, run_case(name, path, token)) for index, name, path in work]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default=None)
    ap.add_argument("--only", default=None, help="comma-separated endpoint names")
    ap.add_argument(
        "--jobs",
        type=int,
        default=int(os.environ.get("API_JOBS", "8")),
        help="tokens run concurrently (1 = the old fully sequential run)",
    )
    args = ap.parse_args()

    application_results = (
        application_list_results() if not args.only or "core_applications" in args.only.split(",") else []
    )
    application_results += reputation_policy_results(args.only)
    tokens = [None, "not-a-token", "m7-expired", "m7-recovery"] + [f"m7-{s}" for s in SUBJECTS]
    # Case lists read the reference through admin_get, so build them first,
    # in suite order.
    work = []
    for name, make in ENDPOINTS.items():
        if args.only and name not in args.only.split(","):
            continue
        work += [(name, path) for path in make()]
    indexed = [(i, name, path) for i, (name, path) in enumerate(work)]

    # Warm-up, sequential: each token's first case, so one-time effects
    # of a token (the expired one is deleted on first use) are settled on
    # all stacks before tokens interleave.
    # Session/CSRF variants exercise the middleware rather than the view:
    # every fifth case of each endpoint.
    sampled = []
    for name in dict.fromkeys(n for _, n, _ in indexed):
        mine = [c for c in indexed if c[1] == name]
        sampled += mine[::5]
    sampled.sort()
    plan = [(t, indexed) for t in tokens] + [(v, sampled) for v in VARIANTS]
    # Every case in Indonesian: which answers Django translates is per view.
    plan += [(v, indexed if v == "lang:id" else sampled) for v in LANGUAGES]
    # Bearer tokens that only one endpoint reads (OAuth2 access tokens).
    for name, extra in ENDPOINT_TOKENS.items():
        mine = [c for c in indexed if c[1] == name]
        if mine:
            plan += [(token, mine) for token in extra]
    done = {}
    for t, (token, cases) in enumerate(plan):
        for index, case in run_token(token, cases[:1]):
            done[(index, t)] = case
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {pool.submit(run_token, token, cases[1:]): t for t, (token, cases) in enumerate(plan)}
        for future in concurrent.futures.as_completed(futures):
            t = futures[future]
            for index, case in future.result():
                done[(index, t)] = case
    results = application_results + [done[key] for key in sorted(done)]
    form_results = {"oauth2_userinfo": userinfo_form_results, "oauth2_token": oauth2_token_form_results,
                    "oauth2_introspect": oauth2_introspect_form_results,
                    "core_applications_check_access": check_access_policy_results}
    for name, cases in form_results.items():
        if not args.only or name in args.only.split(","):
            results.extend(cases())

    served, buckets, statuses = {}, {}, {}
    for r in results:
        served[r["endpoint"]] = served.get(r["endpoint"], 0) + int(r["rust"])
        buckets[r["bucket"]] = buckets.get(r["bucket"], 0) + 1
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
    summary = {
        "cases": len(results),
        "buckets": dict(sorted(buckets.items())),
        "served_by_rust": served,
        "reference_status_histogram": dict(sorted(statuses.items())),
    }
    print(json.dumps(summary))
    if args.report:
        pathlib.Path(args.report).write_text(
            json.dumps({"summary": summary, "results": results}, indent=1) + "\n"
        )
    sys.exit(1 if buckets.get("different") else 0)


if __name__ == "__main__":
    main()
