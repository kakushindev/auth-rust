// k6 load profile for the hybrid canary benchmark (R6): the same requests
// against one stack (BASE). Each endpoint gets its own scenario, run one
// after the other, so their latencies do not mix.
//
// k6 run -e BASE=http://127.0.0.1:29000 -e TOKEN=m7-akadmin tests/bench/hybrid.js
import http from "k6/http";
import { check } from "k6";

const BASE = __ENV.BASE;
const TOKEN = __ENV.TOKEN;
const VUS = Number(__ENV.VUS || 16);
const SECONDS = Number(__ENV.SECONDS || 20);
const PAUSE = 3;

// name, path, whether it sends the API token. `admin_version` is served by
// Django on both stacks: it measures what the front server adds when it
// forwards.
export const ENDPOINTS = [
  ["oauth2_discovery", "/application/o/m8-oidc-rsa/.well-known/openid-configuration", false],
  ["root_config", "/api/v3/root/config/", false],
  ["brands_current", "/api/v3/core/brands/current/", false],
  ["users_me", "/api/v3/core/users/me/", true],
  ["applications_list", "/api/v3/core/applications/?page_size=20", true],
  ["admin_version", "/api/v3/admin/version/", true],
];

export const options = {
  discardResponseBodies: true,
  summaryTrendStats: ["avg", "med", "p(95)", "p(99)", "max"],
  scenarios: Object.fromEntries(
    ENDPOINTS.map(([name, path, auth], index) => [
      name,
      {
        executor: "constant-vus",
        vus: VUS,
        duration: `${SECONDS}s`,
        startTime: `${index * (SECONDS + PAUSE)}s`,
        gracefulStop: "5s",
        exec: "hit",
        env: { BENCH_PATH: path, BENCH_AUTH: auth ? "1" : "" },
        tags: { endpoint: name },
      },
    ]),
  ),
  thresholds: Object.fromEntries(
    ENDPOINTS.flatMap(([name]) => [
      [`http_req_duration{endpoint:${name}}`, ["max>=0"]],
      [`http_reqs{endpoint:${name}}`, ["count>=0"]],
      [`checks{endpoint:${name}}`, ["rate>=0"]],
    ]),
  ),
};

export function hit() {
  const headers = { Host: "authentik.test", Accept: "application/json" };
  if (__ENV.BENCH_AUTH) headers.Authorization = `Bearer ${TOKEN}`;
  const res = http.get(`${BASE}${__ENV.BENCH_PATH}`, { headers, redirects: 0, timeout: "15s" });
  check(res, { "status 200": (r) => r.status === 200 });
}
