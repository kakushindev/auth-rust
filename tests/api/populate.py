"""API tokens for the M7 read-API differential.

Run inside an authentik 2026.2.7 server container after tests/models/populate.py
and tests/rbac/populate.py:
  python -m manage shell < tests/api/populate.py

Every M6 subject (and akadmin) gets a non-expiring API token whose key is
"m7-<username>". Extra tokens cover the edges the read API must decline or
answer like Django: an expired token (Django deletes it while looking it up),
a recovery-intent token, and the inactive user's token.
"""

from datetime import timedelta

from django.core.cache import cache
from django.db import transaction
from django.utils.timezone import now
from guardian.shortcuts import get_anonymous_user
from jwt import encode as sign_fixture_jwt
from jwt.algorithms import RSAAlgorithm

from authentik.core.models import Token, TokenIntents, User

transaction.set_autocommit(False)
subjects = [u for u in User.objects.filter(username__startswith="m6-")] + [
    User.objects.get(username="akadmin")
]
for user in subjects:
    Token.objects.create(
        identifier=f"m7-{user.username}", key=f"m7-{user.username}", user=user,
        intent=TokenIntents.INTENT_API, expiring=False,
    )
admin = User.objects.get(username="akadmin")
Token.objects.create(
    identifier="m7-expired", key="m7-expired", user=admin, intent=TokenIntents.INTENT_API,
    expiring=True, expires=now() - timedelta(days=1),
)
Token.objects.create(
    identifier="m7-recovery", key="m7-recovery", user=admin,
    intent=TokenIntents.INTENT_RECOVERY, expiring=False,
)
# JSON escaping: quotes, backslashes, control characters, non-ASCII.
from authentik.rbac.models import Role  # noqa: E402

Role.objects.create(name='m7-weird "q" \\ \x01\x1f\x7f \u00e9 \u2028 \U0001f600')
# InitialPermissions (tests/models creates none): several permissions, none,
# one; the second carries an object-level view grant for role m6-object.
from django.contrib.auth.models import Permission  # noqa: E402

from authentik.rbac.models import InitialPermissions  # noqa: E402

role_model = Role.objects.get(name="m6-model")
perms = list(Permission.objects.filter(content_type__app_label="authentik_core").order_by("id")[:4])
ip_many = InitialPermissions.objects.create(name="m7-initial-many", role=role_model)
ip_many.permissions.set(perms)
ip_none = InitialPermissions.objects.create(name="m7-initial-none", role=role_model)
ip_one = InitialPermissions.objects.create(
    name='m7-initial "one" \u00e9', role=Role.objects.get(name="m6-object")
)
ip_one.permissions.set(perms[:1])
Role.objects.get(name="m6-object").assign_perms("authentik_rbac.view_initialpermissions", ip_none)
# Brands: every filterable relation set on some row, two client
# certificates, a duplicated domain (not unique in the database), floats and
# escapes in attributes, and an object-level view grant.
from authentik.brands.models import Brand  # noqa: E402
from authentik.crypto.models import CertificateKeyPair  # noqa: E402
from authentik.flows.models import Flow  # noqa: E402

certs = list(CertificateKeyPair.objects.order_by("name")[:2])
flows = {f.slug: f for f in Flow.objects.all()}
full = Brand.objects.create(
    domain="m7-full.test",
    branding_title='m7 "full" \u00e9',
    branding_logo="/static/m7/logo.svg",
    branding_favicon="/static/m7/favicon.ico",
    branding_custom_css=".m7 { color: red; }\n",
    branding_default_flow_background="/static/m7/bg.jpg",
    flow_authentication=flows["default-authentication-flow"],
    flow_invalidation=flows["default-invalidation-flow"],
    flow_user_settings=flows["default-user-settings-flow"],
    web_certificate=certs[0],
    attributes={"f": 1.5, "e": 0.000001, "u": 18446744073709551615, "n": None, "s": "\u2028 \x01", "nested": {"z": 1, "a": [0.1]}},
)
full.client_certificates.set(certs)
one = Brand.objects.create(domain="m7-one.test", branding_title="m7 one", attributes={})
one.client_certificates.set(certs[-1:])
Brand.objects.create(domain="m7-dup.test", branding_title="m7 dup a", web_certificate=certs[-1])
Brand.objects.create(domain="m7-dup.test", branding_title="m7 dup b")
Role.objects.get(name="m6-object").assign_perms("authentik_brands.view_brand", one)
# Notification transports in every mode, with and without webhook mappings.
from authentik.events.models import (  # noqa: E402
    NotificationTransport,
    NotificationWebhookMapping,
    TransportMode,
)

body = NotificationWebhookMapping.objects.create(name="m7-body", expression="return {}")
headers = NotificationWebhookMapping.objects.create(name="m7-headers", expression="return {}")
NotificationTransport.objects.create(
    name="m7-webhook", mode=TransportMode.WEBHOOK, webhook_url="https://hooks.example.test/a_b%",
    webhook_mapping_body=body, webhook_mapping_headers=headers, send_once=True,
)
NotificationTransport.objects.create(
    name="m7-slack \u00e9", mode=TransportMode.WEBHOOK_SLACK, webhook_url="https://slack.example.test/x",
    webhook_mapping_body=body,
)
NotificationTransport.objects.create(
    name="m7-email", mode=TransportMode.EMAIL, email_subject_prefix="", send_once=True,
)
Role.objects.get(name="m6-object").assign_perms("authentik_events.view_notificationwebhookmapping", headers)
local = NotificationTransport.objects.create(name="m7-local", mode=TransportMode.LOCAL)
Role.objects.get(name="m6-object").assign_perms("authentik_events.view_notificationtransport", local)
# Certificate-key pairs: each generated algorithm, a certificate without
# its key, NULL metadata, a microsecond expiry and an object-level grant.
from datetime import UTC, datetime  # noqa: E402

from authentik.crypto.builder import CertificateBuilder, PrivateKeyAlg  # noqa: E402

generated = {}
for alg in [PrivateKeyAlg.RSA, PrivateKeyAlg.ECDSA, PrivateKeyAlg.ED25519]:
    builder = CertificateBuilder(f"m7-cert-{alg}")
    builder.alg = alg
    builder.build(subject_alt_names=["m7.example.test"], validity_days=30)
    generated[alg] = builder.save()
CertificateKeyPair.objects.create(
    name="m7-cert-nokey", certificate_data=generated[PrivateKeyAlg.ECDSA].certificate_data,
)
CertificateKeyPair.objects.filter(pk=generated[PrivateKeyAlg.ED25519].pk).update(
    cert_expiry=datetime(2030, 5, 6, 7, 8, 9, 120, tzinfo=UTC)
)
bare = CertificateKeyPair.objects.create(
    name='m7-cert "bare" \u00e9', certificate_data=generated[PrivateKeyAlg.RSA].certificate_data,
)
CertificateKeyPair.objects.filter(pk=bare.pk).update(
    cert_expiry=None, cert_subject=None, fingerprint_sha256=None, fingerprint_sha1=None,
    key_type=None, managed="m7-managed",
)
Role.objects.get(name="m6-object").assign_perms(
    "authentik_crypto.view_certificatekeypair", generated[PrivateKeyAlg.ECDSA]
)
# Users for UserSerializer: initials from several name shapes, an
# attribute avatar (the tenant tries attributes.m7.avatar first), a
# non-dict path in that walk, and group and role memberships.
from authentik.core.models import Group  # noqa: E402
from authentik.tenants.models import Tenant  # noqa: E402

Tenant.objects.filter(schema_name="public").update(avatars="attributes.m7.avatar,gravatar,initials")
m7_group = Group.objects.create(name="m7-group", attributes={"g": 1.5})
for username, name, attributes in [
    ("m7-user-a", "Ada  Lovelace Byron", {}),
    ("m7-user-b", "\u00df\u00e9 x", {"m7": {"avatar": "https://img.example.test/a.png"}}),
    ("m7-user-c", "", {"m7": {"avatar": ""}}),
    ("m7-user-d", "  ", {"m7": {}}),
    ("m7-user-e", "&lt; <b>", {"m7": "plain"}),
    ("m7-user-f", "\u03a3\u039f\u03a6\u039f\u03a3 one", {"upn": "u@example.test"}),
]:
    u = User.objects.create(username=username, name=name, attributes=attributes, path="users/m7")
    u.groups.add(m7_group)
    if username in ("m7-user-a", "m7-user-b"):
        u.groups.add(Group.objects.get(name="m6-g-super-child"))
        u.roles.add(Role.objects.get(name="m6-model"), Role.objects.get(name="m6-object"))
Role.objects.get(name="m6-object").assign_perms(
    "authentik_core.view_user", User.objects.get(username="m7-user-c")
)
# Events with a fixed action/app, so their lists do not change while the
# stacks log their own events: JSON lookups on context, user and brand.
from authentik.events.models import Event  # noqa: E402

for i, (context, user, brand, ip) in enumerate([
    ({"model": {"pk": "0a1b2c", "app": "authentik_core", "model_name": "user", "name": "x"}}, {"pk": 1, "username": "m7-ev"}, {"name": "m7-brand"}, "10.0.0.1"),
    ({"model": {"pk": 12, "app": "authentik_rbac", "model_name": "role"}}, {"username": "akadmin"}, {}, None),
    ({"username": "m7-ctx", "authorized_application": {"pk": "app-1"}, "f": 1.25}, {}, {"name": "m7-brand"}, "10.0.0.2"),
    ({"http_request": {"path": "/m7", "args": {"q": ["\u00e9"]}}}, {"username": "m7-ev"}, {"pk": "b"}, "2001:db8::1"),
]):
    Event.objects.create(action="custom_m7", app=f"m7.app.{i % 2}", context=context, user=user, brand=brand, client_ip=ip)
# Notifications: one per severity, with and without an event and links,
# for akadmin and m6-direct (the owner filter).
from authentik.events.models import Notification  # noqa: E402

ev = Event.objects.filter(action="custom_m7").order_by("app", "event_uuid").first()
for i, (username, severity, event, link) in enumerate([
    ("akadmin", "notice", ev, "https://example.test/n?a=1&b=\u00e9"),
    ("akadmin", "alert", None, None),
    ("m6-direct", "warning", ev, None),
    ("m6-direct", "notice", None, ""),
]):
    Notification.objects.create(
        user=User.objects.get(username=username), severity=severity, body=f"m7 body {i} \"q\"",
        event=event, hyperlink=link, hyperlink_label="open" if link else None, seen=i % 2 == 1,
    )
# Notification rules: with a destination group (nested GroupSerializer),
# without one, with several transports, and an object-level grant.
from authentik.events.models import NotificationRule  # noqa: E402

rule_a = NotificationRule.objects.create(name="m7-rule-a", severity="alert", destination_group=m7_group)
rule_a.transports.set(NotificationTransport.objects.filter(name__startswith="m7-"))
NotificationRule.objects.create(name="m7-rule-b", severity="notice", destination_event_user=True)
rule_c = NotificationRule.objects.create(
    name="m7-rule-c", severity="warning", destination_group=Group.objects.get(name="m6-g-super-child")
)
Role.objects.get(name="m6-object").assign_perms("authentik_events.view_notificationrule", rule_c)
# Entitlements: one name on two applications (name is unique per app, so
# ordering by name ties), attributes, and an object-level grant.
from authentik.core.models import Application, ApplicationEntitlement  # noqa: E402

apps_m4 = list(Application.objects.order_by("slug")[:2])
for app in apps_m4:
    ApplicationEntitlement.objects.create(name="m7-ent-same", app=app, attributes={"m7": True})
granted = ApplicationEntitlement.objects.create(name="m7-ent-solo", app=apps_m4[0], attributes={"x": [1, 2.5]})
Role.objects.get(name="m6-object").assign_perms("authentik_core.view_applicationentitlement", granted)
# Users that log in over HTTP in sessions.py (M8 session reads): their
# password is a test value of this suite.
for username, group in [("m8-sess-plain", None), ("m8-sess-super", "m6-g-super"), ("m8-sess-inactive", None)]:
    u = User.objects.create(username=username, name=username, path="users/m8")
    u.set_password("m8-test-password")
    u.save()
    if group:
        u.groups.add(Group.objects.get(name=group))
# P2 OIDC providers: an RSA signing key with the per-provider issuer; an
# ECDSA key with an RSA encryption key and the global issuer; HS256 with no
# key; a custom scope mapping (Rust declines it); an Ed25519 key, which
# Django's `from_private_key` refuses.
from authentik.core.models import Application  # noqa: E402
from authentik.flows.models import Flow, FlowDesignation  # noqa: E402
from authentik.providers.oauth2.models import (  # noqa: E402
    IssuerMode,
    OAuth2Provider,
    RedirectURI,
    RedirectURIMatchingMode,
    ScopeMapping,
)

authz_flow = Flow.objects.filter(designation=FlowDesignation.AUTHORIZATION).order_by("slug").first()
inval_flow = Flow.objects.filter(designation=FlowDesignation.INVALIDATION).order_by("slug").first()
for slug, key, enc, issuer, scope_names, uris in [
    ("rsa", generated[PrivateKeyAlg.RSA], None, IssuerMode.PER_PROVIDER,
     ["openid", "email", "profile", "offline_access"], ["https://rp.example.test/cb"]),
    ("ec", generated[PrivateKeyAlg.ECDSA], generated[PrivateKeyAlg.RSA], IssuerMode.GLOBAL,
     ["openid", "entitlements", "ak_proxy", "goauthentik.io/api"], ["https://rp-ec.example.test:8443/cb", "http://localhost:3000/"]),
    ("hs", None, None, IssuerMode.PER_PROVIDER, ["email"], []),
    ("custom", generated[PrivateKeyAlg.RSA], None, IssuerMode.PER_PROVIDER, ["openid", "m4"], []),
    ("ed", generated[PrivateKeyAlg.ED25519], None, IssuerMode.PER_PROVIDER, ["openid"], []),
]:
    provider = OAuth2Provider.objects.create(
        name=f"m8-oidc-{slug}", authorization_flow=authz_flow, invalidation_flow=inval_flow,
        client_id=f"m8-oidc-{slug}", client_secret=f"m8-secret-{slug}",
        signing_key=key, encryption_key=enc, issuer_mode=issuer,
    )
    provider.redirect_uris = [RedirectURI(RedirectURIMatchingMode.STRICT, u) for u in uris]
    provider.save()
    provider.property_mappings.set(ScopeMapping.objects.filter(scope_name__in=scope_names))
    Application.objects.create(name=f"m8-oidc-{slug}", slug=f"m8-oidc-{slug}", provider=provider)
# P2 userinfo: access tokens (their strings are the cases' bearer tokens)
# for each branch of `protected_resource_view` and the claims.
import json as _json  # noqa: E402

from authentik.providers.oauth2.id_token import IDToken  # noqa: E402
from authentik.providers.oauth2.models import AccessToken, RefreshToken  # noqa: E402

oidc = {p.name.removeprefix("m8-oidc-"): p for p in OAuth2Provider.objects.filter(name__startswith="m8-oidc-")}
future, past = now() + timedelta(days=3650), now() - timedelta(days=1)
for token, slug, username, scope, extra, id_token in [
    ("m8-at-full", "rsa", "m6-super", "openid email profile", {}, {"sub": "sub-full", "nonce": "n-1"}),
    ("m8-at-noprofile", "rsa", "m6-none", "openid email", {}, {"sub": "sub-np"}),
    ("m8-at-noopenid", "rsa", "m6-none", "email profile", {}, {"sub": "sub-no"}),
    ("m8-at-expired", "rsa", "m6-none", "openid", {"expires": past}, {"sub": "sub-exp"}),
    ("m8-at-notexpiring", "rsa", "m6-none", "openid profile", {"expires": past, "expiring": False}, {"sub": "sub-ne", "nonce": ""}),
    ("m8-at-revoked", "rsa", "m6-none", "openid", {"revoked": True}, {"sub": "sub-rev"}),
    ("m8-at-empty", "ec", "m6-direct", "openid goauthentik.io/api offline_access", {}, {"sub": None, "nonce": "n-2"}),
    ("m8-at-custom", "custom", "m6-none", "openid m4", {}, {"sub": "sub-c"}),
    ("m8-at-entitlements", "ec", "m6-none", "openid entitlements", {}, {"sub": "sub-e"}),
    ("m8-at-unicode", "rsa", "m4-user-0-ü", "openid profile email", {}, {"sub": "sub-ü", "nonce": "é"}),
]:
    AccessToken.objects.create(
        provider=oidc[slug], user=User.objects.get(username=username), token=token, _scope=scope,
        auth_time=now(), expires=extra.get("expires", future), expiring=extra.get("expiring", True),
        revoked=extra.get("revoked", False), _id_token=_json.dumps(id_token),
    )

# Batch 43: rejected refresh grants. Revocation is checked only after expiry.
refresh_provider = oidc["rsa"]
refresh_user = User.objects.get(username="m6-none")
refresh_auth_time = past - timedelta(days=1)
for suffix, expiry, revoked in (("expired", past, False), ("revoked", future, True)):
    refresh_token = RefreshToken(
        token=f"p2-fixture-refresh-{suffix}", provider=refresh_provider, user=refresh_user,
        _scope="openid offline_access", auth_time=refresh_auth_time, session=None,
        expires=expiry, expiring=True, revoked=revoked,
    )
    refresh_token.id_token = IDToken(
        iss="http://authentik.test/application/o/m8-oidc-rsa/", sub=refresh_user.uid,
        aud=refresh_provider.client_id, exp=int(expiry.timestamp()),
        iat=int(refresh_auth_time.timestamp()), auth_time=int(refresh_auth_time.timestamp()),
    )
    refresh_token.save()

# Batch 42: disposable confidential clients and sessionless S256/plain codes.
from datetime import UTC, datetime  # noqa: E402

from authentik.common.oauth.constants import SubModes  # noqa: E402
from authentik.providers.oauth2.models import AuthorizationCode, ClientTypes  # noqa: E402
from authentik.providers.oauth2.utils import pkce_s256_challenge  # noqa: E402

code_mappings = [
    ScopeMapping.objects.get(managed=f"goauthentik.io/providers/oauth2/scope-{scope}")
    for scope in ("openid", "email")
]
code_providers = {}
for code_client in ("p2-code-s256", "p2-code-other"):
    code_provider = OAuth2Provider(
        name=code_client, client_id=code_client,
        client_secret=f"batch42-fixture-only-hs256-{code_client}",
        client_type=ClientTypes.CONFIDENTIAL, authorization_flow=authz_flow, invalidation_flow=inval_flow,
        issuer_mode=IssuerMode.PER_PROVIDER, sub_mode=SubModes.USER_ID,
        include_claims_in_id_token=False, access_token_validity="hours=1",
        signing_key=None, encryption_key=None,
    )
    code_provider.redirect_uris = [RedirectURI(RedirectURIMatchingMode.STRICT, "https://p2-rp.example.test/cb")]
    code_provider.save()
    code_provider.property_mappings.set(code_mappings)
    Application.objects.create(name=code_client, slug=code_client, provider=code_provider)
    code_providers[code_client] = code_provider
code_user = User.objects.get(username="m6-none")
s256_challenge = pkce_s256_challenge("p2-fixture-s256-verifier-abcdefghijklmnopqrstuvwxyz")
for suffix, expiry, method, challenge in (
    ("s256", future, "S256", s256_challenge),
    ("expired", past, "S256", s256_challenge),
    ("plain", future, "plain", "p2-fixture-plain-verifier-abcdefghijklmnopqrstuvwxyz"),
):
    AuthorizationCode.objects.create(
        code=f"p2-fixture-authorization-code-{suffix}", provider=code_providers["p2-code-s256"],
        user=code_user, session=None, _scope="openid email",
        nonce="p2-fixture-nonce", auth_time=datetime(2025, 1, 2, 3, 4, 5, tzinfo=UTC),
        expires=expiry, code_challenge_method=method, code_challenge=challenge,
    )

# P2 native issuance: production-shaped codes. RS256 with claims in the ID
# token, a hashed subject, a session whose login event used a password and
# MFA, and offline_access; ES256 with a UPN subject, Unicode claims and PKCE.
from authentik.core.models import AuthenticatedSession, Session  # noqa: E402
from authentik.core.sessions import SessionStore  # noqa: E402
from authentik.events.models import Event, EventAction  # noqa: E402
from authentik.events.signals import SESSION_LOGIN_EVENT  # noqa: E402

prod_user = User.objects.get(username="m6-super")
prod_store = SessionStore(last_ip="10.0.0.1")
prod_store[SESSION_LOGIN_EVENT] = Event(
    action=EventAction.LOGIN, user={"pk": prod_user.pk, "username": prod_user.username},
    context={"auth_method": "password", "auth_method_args": {"mfa_devices": []}},
)
prod_store.set_expiry(future)
prod_store.create()
prod_session = AuthenticatedSession.objects.create(
    session=Session.objects.get(session_key=prod_store.session_key), user=prod_user,
)
prod_ec = OAuth2Provider(
    name="p2-prod-ec", client_id="p2-prod-ec", client_secret="p2-prod-secret-ec",
    client_type=ClientTypes.CONFIDENTIAL, authorization_flow=authz_flow, invalidation_flow=inval_flow,
    issuer_mode=IssuerMode.GLOBAL, sub_mode=SubModes.USER_UPN, include_claims_in_id_token=True,
    access_token_validity="minutes=5", refresh_token_threshold="days=1",
    signing_key=generated[PrivateKeyAlg.ECDSA],
)
prod_ec.redirect_uris = [RedirectURI(RedirectURIMatchingMode.STRICT, "https://p2-prod.example.test/cb")]
prod_ec.save()
prod_ec.property_mappings.set(
    ScopeMapping.objects.filter(scope_name__in=["openid", "email", "profile", "offline_access"]))
Application.objects.create(name="p2-prod-ec", slug="p2-prod-ec", provider=prod_ec)
AuthorizationCode.objects.create(
    code="p2-prod-code-rsa", provider=oidc["rsa"], user=prod_user, session=prod_session,
    _scope="openid email profile offline_access", nonce="p2-prod-nonce",
    auth_time=datetime(2025, 2, 3, 4, 5, 6, 789000, tzinfo=UTC), expires=future,
)
AuthorizationCode.objects.create(
    code="p2-prod-code-ec", provider=prod_ec, user=User.objects.get(username="m4-user-0-ü"),
    session=None, _scope="openid  profile email", nonce=None,
    auth_time=datetime(2025, 2, 3, 4, 5, 6, tzinfo=UTC), expires=future,
    code_challenge_method="S256", code_challenge=s256_challenge,
)
# Live refresh tokens: rotation (RS256, session), a scope request without
# offline_access, and a threshold that keeps the token (ES256).
for token, provider, user, session, scope, nonce in (
    ("p2-prod-refresh-rotate", oidc["rsa"], prod_user, prod_session,
     "openid email profile offline_access", "p2-prod-refresh-nonce"),
    ("p2-prod-refresh-scope", oidc["rsa"], prod_user, None, "openid offline_access", None),
    ("p2-prod-refresh-keep", prod_ec, User.objects.get(username="m4-user-0-ü"), None,
     "openid profile offline_access", None),
):
    live_refresh = RefreshToken(
        token=token, provider=provider, user=user, _scope=scope, session=session,
        auth_time=datetime(2025, 3, 4, 5, 6, 7, tzinfo=UTC), expires=future, expiring=True,
    )
    live_refresh.id_token = IDToken(iss="http://authentik.test/", sub="fixture", aud=provider.client_id,
                                    exp=int(future.timestamp()), iat=0, auth_time=0, nonce=nonce)
    live_refresh.save()
# Introspection and revocation: the RSA provider federates the ES256 client,
# and disposable tokens to revoke.
oidc["rsa"].jwt_federation_providers.add(prod_ec)
for token, model in (("p2-revoke-access", AccessToken), ("p2-revoke-federated", AccessToken),
                     ("p2-revoke-refresh", RefreshToken)):
    model.objects.create(
        provider=oidc["rsa"], user=prod_user, token=token, _scope="openid offline_access",
        auth_time=datetime(2025, 3, 4, 5, 6, 7, tzinfo=UTC), expires=future,
        _id_token=_json.dumps({"sub": "revoke"}),
    )
# P3 policy engine: applications with static bindings over the m6 group
# tree (parent > child > grandchild), and one policy binding.
from authentik.policies.dummy.models import DummyPolicy  # noqa: E402
from authentik.policies.models import PolicyBinding  # noqa: E402
from authentik.policies.reputation.models import Reputation, ReputationPolicy  # noqa: E402

g_parent, g_child = Group.objects.get(name="m6-g-parent"), Group.objects.get(name="m6-g-child")
u_none, u_child = User.objects.get(username="m6-none"), User.objects.get(username="m6-child-direct")
for slug, mode, bindings in (
    ("p3-open", "any", []),
    ("p3-group-parent", "any", [{"group": g_parent}]),
    ("p3-group-child-negate", "any", [{"group": g_child, "negate": True}]),
    ("p3-user", "any", [{"user": u_none}]),
    ("p3-user-negate", "any", [{"user": u_none, "negate": True}]),
    ("p3-all", "all", [{"group": g_parent}, {"user": u_child}]),
    ("p3-any-mixed", "any", [{"group": g_child}, {"user": u_none}]),
    ("p3-all-negate", "all", [{"group": g_child, "negate": True}, {"user": u_none, "negate": True}]),
    ("p3-disabled", "any", [{"group": g_parent, "enabled": False}]),
    ("p3-policy", "any", [{"policy": DummyPolicy.objects.create(
        name="p3-dummy", result=True, wait_min=0, wait_max=0)}]),
):
    p3_app = Application.objects.create(name=slug, slug=slug, policy_engine_mode=mode)
    for order, binding in enumerate(bindings):
        PolicyBinding.objects.create(target=p3_app, order=order, **binding)
p3_launch = OAuth2Provider.objects.create(
    name="p3-explicit-launch", authorization_flow=authz_flow, invalidation_flow=inval_flow,
)
p3_launch.redirect_uris = [
    RedirectURI(RedirectURIMatchingMode.STRICT, "https://p3.example.test/cb;param=1"),
]
p3_launch.save()
Application.objects.create(
    name="p3-explicit-launch", slug="p3-explicit-launch", provider=p3_launch,
    meta_launch_url="https://p3.example.test/start",
)
Reputation.objects.create(identifier=u_none.username, ip="192.0.2.42", score=-7)
Reputation.objects.create(identifier="p3-unrelated", ip="192.0.2.100", score=-1000)
for suffix, threshold, negate, mode, static_user in (
    ("pass", -5, False, "any", None),
    ("deny", -10, False, "any", None),
    ("negate", -10, True, "any", None),
    ("mixed-all", -5, False, "all", u_child),
    ("mixed-any", -10, False, "any", u_none),
):
    slug = f"p3-reputation-{suffix}"
    app = Application.objects.create(name=slug, slug=slug, policy_engine_mode=mode)
    policy = ReputationPolicy.objects.create(
        name=slug, check_ip=False, check_username=True, threshold=threshold,
    )
    PolicyBinding.objects.create(target=app, policy=policy, negate=negate, order=0)
    if static_user is not None:
        PolicyBinding.objects.create(target=app, user=static_user, order=1)
for suffix, check_ip, check_username, execution_logging, threshold in (
    ("ip", True, False, False, -1),
    ("ip-miss", True, False, False, -1),
    ("both", True, True, False, -10),
    ("unfiltered", False, False, False, -500),
    ("audit", False, True, True, -5),
):
    slug = f"p3-reputation-{suffix}"
    app = Application.objects.create(name=slug, slug=slug)
    policy = ReputationPolicy.objects.create(
        name=slug, check_ip=check_ip, check_username=check_username,
        execution_logging=execution_logging, threshold=threshold,
    )
    PolicyBinding.objects.create(target=app, policy=policy, order=0)

# Explicit app-password OAuth grants, including an inactive token and an app
# whose static bindings deny this subject.
for suffix, expires in (("live", future), ("expired", past)):
    Token.objects.create(
        identifier=f"p3-app-password-{suffix}", user=u_none,
        key=f"p3-app-password-fixture-{suffix}", intent=TokenIntents.INTENT_APP_PASSWORD,
        expires=expires, expiring=True,
    )
Token.objects.create(
    identifier="p3-app-password-inactive", user=User.objects.get(username="m6-inactive"),
    key="p3-app-password-fixture-inactive", intent=TokenIntents.INTENT_APP_PASSWORD,
    expiring=False,
)
# In the mixed case the live row must sort before the expired row so an
# implementation that only checks the first match cannot pass the regression.
for suffix, key, expires, token_uuid in (
    ("expired-write", "p3-app-password-fixture-expired-write", past, "b2c9060f-2e4b-427d-b4d8-bd129df82a01"),
    ("mixed-live", "p3-app-password-fixture-mixed", future, "b2c9060f-2e4b-427d-b4d8-bd129df82a02"),
    ("mixed-expired", "p3-app-password-fixture-mixed", past, "b2c9060f-2e4b-427d-b4d8-bd129df82a03"),
):
    Token.objects.create(
        identifier=f"p3-app-password-{suffix}", user=u_none, key=key,
        intent=TokenIntents.INTENT_APP_PASSWORD, expires=expires, expiring=True, token_uuid=token_uuid,
    )
PolicyBinding.objects.create(target=Application.objects.get(slug="p2-code-other"), user=u_child, order=0)

# The standard client-secret path creates or updates a service account before
# evaluating access. Keep these providers separate from the app-password cases.
custom_generated_mapping = ScopeMapping.objects.create(
    name="Batch 50 generated grant fixture mapping", scope_name="openid",
    expression='return {"generated_fixture": True}',
)
for case in ("new", "existing", "denied", "unbound", "custom", "fractional"):
    client_id = f"p3-generated-{case}"
    provider_name = "p3-existing-provider-name" if case == "existing" else client_id
    slug = "p3-existing-application-slug" if case == "existing" else client_id
    provider = OAuth2Provider.objects.create(
        name=provider_name, client_id=client_id, client_secret=f"fixture-client-secret-{client_id}",
        client_type=ClientTypes.CONFIDENTIAL, issuer_mode=IssuerMode.PER_PROVIDER,
        sub_mode=SubModes.USER_USERNAME, signing_key=generated[PrivateKeyAlg.RSA],
        authorization_flow=authz_flow, invalidation_flow=inval_flow,
        include_claims_in_id_token=case == "custom",
        access_token_validity="seconds=3600.5" if case == "fractional" else "hours=1",
    )
    provider.property_mappings.add(custom_generated_mapping if case == "custom" else code_mappings[0])
    if case != "unbound":
        app = Application.objects.create(name=f"Generated {case}", slug=slug, provider=provider)
        if case == "denied":
            PolicyBinding.objects.create(target=app, user=u_child, order=0)
    if case == "existing":
        User.objects.create(
            username=f"ak-{provider_name}-client_credentials", name="Prior fixture name",
            email="preserved@example.test", path="prior/path", attributes={"keep": [True, 17]},
            password="!existing-fixture", is_active=True, last_login=past,
        )

# Signed, stored access tokens for the provider-to-provider assertion path.
from authentik.sources.oauth.models import OAuthSource  # noqa: E402

for case, upstream_providers in (
    ("allow", (oidc["rsa"], prod_ec)), ("deny", (oidc["rsa"],)), ("untrusted", (prod_ec,)),
    ("mixed", (oidc["rsa"],)),
):
    slug = f"p3-assert-{case}"
    recipient = OAuth2Provider.objects.create(
        name=slug, client_id=slug, issuer_mode=IssuerMode.PER_PROVIDER,
        sub_mode=SubModes.USER_USERNAME, signing_key=generated[PrivateKeyAlg.RSA],
        authorization_flow=authz_flow, invalidation_flow=inval_flow,
        include_claims_in_id_token=False, access_token_validity="hours=1",
    )
    recipient.property_mappings.add(code_mappings[0])
    recipient.jwt_federation_providers.add(*upstream_providers)
    if case == "mixed":
        recipient.jwt_federation_sources.add(OAuthSource.objects.get(slug="m4-oauth"))
    app = Application.objects.create(name=slug, slug=slug, provider=recipient)
    if case == "deny":
        PolicyBinding.objects.create(target=app, user=u_child, order=0)

for marker, provider, expiry, not_before in (
    ("rsa", oidc["rsa"], future, past), ("ec", prod_ec, future, past),
    ("expired", oidc["rsa"], past, past), ("future", oidc["rsa"], future + timedelta(days=1), future),
    ("unicode-claim", oidc["rsa"], future, past),
):
    claims = {
        "iss": "https://fixture.example.test/", "aud": "p3-assertion-fixture", "sub": u_none.username,
        "jti": f"p3-federated-{marker}", "exp": int(expiry.timestamp()),
        "iat": int(past.timestamp()), "nbf": int(not_before.timestamp()),
    }
    if marker == "unicode-claim":
        # Django's case-insensitive SIGNATURE filter also matches dotted capital I.
        claims["fixture"] = {"S\u0130GNATURE": "synthetic-value"}
    key, algorithm = provider.jwt_key
    AccessToken.objects.create(
        provider=provider, user=u_none, token=sign_fixture_jwt(claims, key, algorithm=algorithm),
        _scope=f"p3-federated-fixture-{marker}", auth_time=past, expires=future,
        _id_token=_json.dumps(claims),
    )

# Source assertions are signed by the ephemeral fixture certificate and sent
# by the write harness. The cache markers are fixture input only.
source_key = generated[PrivateKeyAlg.RSA].private_key
source_kid = "p3-source-assertion-rsa"
source_jwk = RSAAlgorithm.to_jwk(source_key.public_key(), as_dict=True)
jwt_source = OAuthSource.objects.create(
    name="P3 JWT source", slug="p3-jwt-source", provider_type="openidconnect",
    oidc_jwks={"keys": [
        {**source_jwk, "kid": "fixture-retired-key", "alg": "RS256", "use": "sig"},
        {**source_jwk, "kid": source_kid, "use": "sig"},
    ]},
)
for suffix, bound_user in (("allow", get_anonymous_user()), ("deny", u_none)):
    slug = f"p3-source-assert-{suffix}"
    recipient = OAuth2Provider.objects.create(
        name=slug, client_id=slug, issuer_mode=IssuerMode.PER_PROVIDER,
        sub_mode=SubModes.USER_USERNAME, signing_key=generated[PrivateKeyAlg.RSA],
        authorization_flow=authz_flow, invalidation_flow=inval_flow,
        include_claims_in_id_token=False, access_token_validity="hours=1",
    )
    recipient.property_mappings.add(code_mappings[0])
    recipient.jwt_federation_sources.add(jwt_source)
    if suffix == "allow":
        recipient.jwt_federation_providers.add(oidc["rsa"])
    app = Application.objects.create(name=slug, slug=slug, provider=recipient)
    PolicyBinding.objects.create(target=app, user=bound_user, order=0)

for marker, subject, expiry in (
    ("create", "workload", future),
    ("reuse", "workload", future + timedelta(days=1)),
    ("deny", u_none.username, future),
):
    claims = {
        "iss": "https://source.fixture.example.test/", "aud": "p3-source-assertion-fixture", "sub": subject,
        "jti": f"p3-source-assertion-{marker}", "exp": int(expiry.timestamp()),
        "iat": int(past.timestamp()), "nbf": int(past.timestamp()),
    }
    assertion = sign_fixture_jwt(claims, source_key, algorithm="RS256", headers={"kid": source_kid})
    cache.set(f"p3-source-assertion-fixture/{marker}", assertion, timeout=None)
    if marker == "create":
        # This assertion also passes provider signature verification. The
        # anonymous binding and source-only LOGIN audit pin source precedence.
        AccessToken.objects.create(
            provider=oidc["rsa"], user=u_none, token=assertion, _scope="p3-source-assertion-precedence-fixture",
            auth_time=past, expires=expiry, expiring=True, _id_token=_json.dumps(claims),
        )
# P3 authorize: a code-flow client on the implicit-consent authorization flow.
p3_implicit = OAuth2Provider.objects.create(
    name="p3-implicit", client_id="p3-implicit", client_secret="p3-implicit-fixture-secret",
    client_type=ClientTypes.CONFIDENTIAL, issuer_mode=IssuerMode.PER_PROVIDER,
    authorization_flow=Flow.objects.get(slug="default-provider-authorization-implicit-consent"),
    invalidation_flow=inval_flow, signing_key=None, encryption_key=None,
)
p3_implicit.redirect_uris = [RedirectURI(RedirectURIMatchingMode.STRICT, "https://p3-implicit.example.test/cb?x=1")]
p3_implicit.save()
p3_implicit.property_mappings.set([
    ScopeMapping.objects.get(managed=f"goauthentik.io/providers/oauth2/scope-{scope}")
    for scope in ("openid", "email", "profile")
])
Application.objects.create(name="P3 Implicit", slug="p3-implicit", provider=p3_implicit)
transaction.commit()
print(f"[populate] tokens for {len(subjects)} subjects")
print("[populate] ok")
