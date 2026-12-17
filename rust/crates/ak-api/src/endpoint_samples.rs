//! Paths the routing tests try: every ported prefix with a list, a detail,
//! each of its actions, a nested path and malformed keys, and the exact and
//! parameter paths.

pub(crate) const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"];

const PREFIXES: &[&str] = &[
    "/api/v3/rbac/roles/",
    "/api/v3/rbac/initial_permissions/",
    "/api/v3/rbac/permissions/",
    "/api/v3/rbac/permissions/assigned_by_roles/",
    "/api/v3/rbac/permissions/roles/",
    "/api/v3/core/brands/",
    "/api/v3/events/transports/",
    "/api/v3/propertymappings/notification/",
    "/api/v3/crypto/certificatekeypairs/",
    "/api/v3/core/users/",
    "/api/v3/core/groups/",
    "/api/v3/core/tokens/",
    "/api/v3/events/events/",
    "/api/v3/flows/instances/",
    "/api/v3/core/applications/",
    "/api/v3/events/notifications/",
    "/api/v3/core/application_entitlements/",
    "/api/v3/events/rules/",
    "/application/o/",
    "/api/v3/admin/",
];

const KEYS: &[&str] = &[
    "abc",
    "a.b",
    "current",
    "generate",
    "export",
    "service_account",
    "me",
    "impersonate_end",
    "paths",
    "top_per_user",
    "volume",
    "actions",
    "cache_info",
    "cache_clear",
    "import",
    "mark_all_seen",
    "assigned_by_roles",
    "roles",
    "token",
    "userinfo",
    "authorize",
];

const OTHERS: &[&str] = &[
    "/application/o/token/",
    "/application/o/userinfo/",
    "/application/o/introspect/",
    "/application/o/revoke/",
    "/application/o/app-1/jwks/",
    "/application/o/app.1/jwks/",
    "/application/o/app-1/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server/application/o/app-1/",
    "/api/v3/core/applications/app-1/check_access/",
    "/api/v3/core/applications/a.b/check_access/",
    "/api/v3/core/brands/current/",
    "/api/v3/root/config/",
    "/api/v3/core/users/me/",
    "/api/v3/events/notifications/mark_all_seen/",
    "/api/v3/flows/executor/default-authentication-flow/",
    "/api/v3/flows/executor/default-invalidation-flow/",
    "/application/o/authorize/",
    "/",
    "",
];

pub(crate) fn paths() -> Vec<String> {
    let mut paths: Vec<String> = OTHERS.iter().map(|p| (*p).to_owned()).collect();
    for prefix in PREFIXES {
        paths.push((*prefix).to_owned());
        paths.push(prefix.trim_end_matches('/').to_owned());
        for key in KEYS {
            paths.push(format!("{prefix}{key}/"));
            paths.push(format!("{prefix}{key}"));
            paths.push(format!("{prefix}{key}/used_by/"));
        }
    }
    paths
}
