#!/usr/bin/env python3
"""Real-Chrome Browser SPA Release Gate for Pomerium Stateful HA (SQLite + GCS Testbench, DataBroker OFF).

Run:
  python3 -u scripts/browser_spa_gate.py /path/to/pomerium
  python3 -u scripts/browser_spa_gate.py /path/to/pomerium --control=split-prefix

Exercises real customer SPA journeys through real Chrome tabs and Chrome's own
browser cookie jar via the public TLS load balancer, real Keycloak (rotating
refresh tokens), 3 Core+Envoy replicas with separate private SQLite projections,
and one GCS Testbench bucket with legacy DataBroker disabled.

No seeded sessions and no copying cookies into Python HTTP clients.
Requires Python 3.11+, Go, OpenSSL, Chrome, Docker and standalone playwright-cli.
"""

import argparse
import base64
import collections
import http.client
import http.server
import json
import os
import re
import secrets
import signal
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import state_ha_harness as H

if not __debug__:
    raise RuntimeError("Run without -O to enable assertions.")

parser = argparse.ArgumentParser(description="Real-Chrome Browser SPA Release Gate")
parser.add_argument("repo", help="Path to Pomerium repository")
parser.add_argument(
    "--topology",
    choices=["ha", "standalone"],
    default="ha",
    help="ha: 3 Core+Envoy replicas with private SQLite + GCS Testbench; standalone: 1 Core+Envoy with file:// SQLite WAL only (no bucket)",
)
parser.add_argument(
    "--control",
    choices=["none", "split-prefix"],
    default="none",
    help="Optional negative control to prove the gate fails on broken HA state",
)
args = parser.parse_args()
repo = Path(args.repo).resolve(strict=True)
topology = args.topology
control_mode = args.control
if topology == "standalone" and control_mode != "none":
    raise SystemExit("--control=split-prefix is an HA-only negative control")
REPLICA_COUNT = 1 if topology == "standalone" else 3
EXPECTED_REPLICAS = set(range(1, REPLICA_COUNT + 1))

pool = H.PortPool()
port = pool.next
endpoint = H.endpoint
digest = H.digest
run = H.run

suffix = secrets.token_hex(5)
HERD_USERS = [f"herd{i}" for i in range(6)]
ALL_USERS = ["casey", *HERD_USERS]
LABEL_KEY = "pomerium.spa.gate"

config = {
    "prefix": f"pm-spa-{topology[:2]}-" + suffix,
    "pub": port(),
    "proxy": port(),
    "app": port(),
    "ctrl": port(),
    "kc": port(),
    "gs": port() if topology == "ha" else 0,
    "bucket": "spa-gate-" + suffix,
    "kcsecret": secrets.token_hex(16),
    "pw": secrets.token_urlsafe(18),
    "user": "casey",
    "repls": [(port(), port(), port()) for _ in range(REPLICA_COUNT)],
}
P = config["pub"]
CTRL = config["ctrl"]
rate_port = port() if topology == "ha" else 0


def clean():
    H.clean_containers(config["prefix"], LABEL_KEY)


def provision():
    users = [
        {
            "username": u,
            "email": f"{u}@example.test",
            "firstName": u.capitalize(),
            "lastName": "User",
            "emailVerified": True,
            "enabled": True,
            "credentials": [
                {"type": "password", "temporary": False, "value": config["pw"]}
            ],
        }
        for u in ALL_USERS
    ]
    realm = {
        "realm": "pomerium-e2e",
        "enabled": True,
        "sslRequired": "none",
        "accessTokenLifespan": 15,
        "revokeRefreshToken": True,
        "refreshTokenMaxReuse": 0,
        "registrationAllowed": False,
        "loginWithEmailAllowed": True,
        "clients": [
            {
                "clientId": "pomerium",
                "secret": config["kcsecret"],
                "protocol": "openid-connect",
                "publicClient": False,
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "redirectUris": [
                    f"https://authenticate.localhost.pomerium.io:{P}/oauth2/callback"
                ],
            }
        ],
        "users": users,
    }
    if topology == "standalone":
        H.provision_keycloak_only(
            config["prefix"],
            LABEL_KEY,
            config["kc"],
            config["proxy"],
            realm,
        )
    else:
        H.provision_gcs_and_keycloak(
            config["prefix"],
            LABEL_KEY,
            config["gs"],
            config["kc"],
            config["proxy"],
            config["bucket"],
            realm,
        )


shared, cookie_secret = H.random_b64_key(), H.random_b64_key()
lock = threading.Lock()
events = []
edge_log = []
bucket_requests = []
bucket_ops = []
session_commits = []
last_grant_write = {}
limits = []

# Upstream hold latches for out-of-order response stress test in Journey 9a
upstream_hold_arrived = threading.Event()
upstream_hold_release = threading.Event()
upstream_hold_label = ""
upstream_arrival_log = []

# Public TLS LB routing state
lb_mode = "round_robin"  # "round_robin" | "pin:0" | "pin:1" | "pin:2" | "cold_b_handoff"
handoff_stage = "login_on_a"  # "login_on_a" -> "land_on_b" -> "round_robin"
cold_b_prior_hits = None
replica_hits = [0] * REPLICA_COUNT
seq = 0
last_token_ts_by_user = {}


def safe_url(u):
    """Strip query strings and fragments so signed URLs, state, and codes never appear in logs."""
    if not u:
        return ""
    p = urllib.parse.urlsplit(u)
    if p.scheme and p.netloc:
        return f"{p.scheme}://{p.netloc}{p.path}"
    return p.path


def has_clearing_set_cookie(set_cookies, name="_pomerium"):
    prefix = f"{name}="
    for sc in set_cookies or ():
        if sc.startswith(prefix) and (
            sc.startswith(f"{name}=;")
            or "Max-Age=0" in sc
            or "expires=Thu, 01 Jan 1970" in sc
            or "Max-Age=-1" in sc
        ):
            return True
    return False


def safe_edge_summary(e):
    if not e:
        return None
    return {
        "replica": e["replica"],
        "host": e["host"],
        "path": e["path"],
        "status": e["status"],
        "redirect_target": e["redirect_target"],
        "clears_session_cookie": e["clears_session_cookie"],
    }


def log_event(*a):
    events.append(" ".join(map(str, [time.time(), *a])))


def count_events(start_idx, tag):
    return [line for line in events[start_idx:] if tag in line]


def pop_fault():
    with lock:
        p = Path("fault")
        if p.exists():
            x = p.read_text().strip()
            p.unlink()
            return x
    return ""


SPA_HTML = """<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Pomerium SPA Gate</title>
  <link rel="icon" href="data:,">
</head>
<body>
  <div id="app">loading</div>
  <script>
    (async () => {
      const results = [];
      const fetches = Array.from({length: 6}, (_, i) =>
        fetch(`/api/me?boot=${i}`, {
          headers: { Accept: "application/json" },
          credentials: "same-origin",
          redirect: "manual",
        }).then(async (r) => {
          const replica = Number(r.headers.get("x-lb-replica") || "0");
          let body = null;
          try { body = await r.json(); } catch (_) { body = await r.text(); }
          return { i, status: r.status, type: r.type, replica, body };
        })
      );
      const settled = await Promise.all(fetches);
      results.push(...settled);
      window.__SPA_BOOT = results;
      document.getElementById("app").textContent = JSON.stringify({
        ok: settled.every((x) => x.status === 200),
        count: settled.length,
        user: settled[0]?.body?.user || "",
      });
      document.body.dataset.bootReady = "1";
    })();
  </script>
</body>
</html>
"""


Server = H.QuietThreadingHTTPServer


class ControlHandler(http.server.BaseHTTPRequestHandler):
    """Local coordination channel for Playwright Node.js scripts (zero cookies, zero Pomerium traffic)."""

    def log_message(self, *a):
        pass

    def _reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/wait-held":
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if Path("consumed").exists():
                    return self._reply(200, {"held": True})
                time.sleep(0.05)
            return self._reply(504, {"held": False})
        if parsed.path == "/wait-upstream-hold":
            ok = upstream_hold_arrived.wait(timeout=10.0)
            return self._reply(200 if ok else 504, {"held": ok})
        if parsed.path == "/edge-count":
            return self._reply(
                200,
                {
                    "edge_count": len(edge_log),
                    "event_count": len(events),
                    "bucket_op_count": len(bucket_ops),
                },
            )
        if parsed.path == "/commit-ts":
            return self._reply(200, {"ts": last_token_ts_by_user.get("casey", time.time())})
        return self._reply(404, {"error": "not found"})

    def do_POST(self):
        global lb_mode, upstream_hold_label
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/release-held":
            Path("consumed").unlink(missing_ok=True)
            return self._reply(200, {"released": True})
        if parsed.path == "/arm-upstream-hold":
            upstream_hold_label = qs.get("label", [""])[0]
            upstream_hold_arrived.clear()
            upstream_hold_release.clear()
            return self._reply(200, {"armed": upstream_hold_label})
        if parsed.path == "/release-upstream-hold":
            upstream_hold_release.set()
            return self._reply(200, {"released": True})
        if parsed.path == "/pin":
            rep = qs.get("replica", ["rr"])[0]
            with lock:
                lb_mode = "round_robin" if rep == "rr" else f"pin:{int(rep)}"
            return self._reply(200, {"lb_mode": lb_mode})
        if parsed.path == "/kill-replica":
            rep = int(qs.get("replica", ["0"])[0])
            t_kill_start = time.time()
            stop(rep, kill=True)
            if qs.get("reopen", ["0"])[0] == "1":
                ce = qs.get("cookie_expire", ["12s"])[0]
                si = qs.get("strict_idle", ["5s"])[0]
                start(rep, cookie_expire=ce, strict_idle=si)
            return self._reply(200, {"killed": rep + 1, "ts": t_kill_start})
        return self._reply(404, {"error": "not found"})


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.serve()

    def do_POST(self):
        self.serve()

    def do_HEAD(self):
        self.serve()

    def do_OPTIONS(self):
        self.serve()

    def reply(self, code, body, headers=()):
        self.close_connection = True
        self.send_response(code)
        for k, x in headers:
            if k.lower() not in (
                "content-length",
                "connection",
                "transfer-encoding",
                "server",
                "date",
                "keep-alive",
            ):
                self.send_header(k, x)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def serve(self):
        global seq, handoff_stage, cold_b_prior_hits
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        p = self.server.server_port

        if p == config["app"]:
            jwt_hdr = self.headers.get("X-Pomerium-Jwt-Assertion", "")
            if not jwt_hdr:
                return self.reply(502, b'{"error":"no pomerium jwt assertion"}', [("Content-Type", "application/json")])
            access = self.headers.get("X-Review-Token", "")
            if not access:
                return self.reply(502, b'{"error":"no access token header"}', [("Content-Type", "application/json")])
            try:
                assert_claims = json.loads(
                    base64.urlsafe_b64decode(jwt_hdr.split(".")[1] + "==")
                )
                claims = json.loads(
                    base64.urlsafe_b64decode(access.split(".")[1] + "==")
                )
                assert claims["iss"] == f"http://127.0.0.1:{config['proxy']}/realms/pomerium-e2e"
                assert claims["exp"] > time.time()
                assert claims["preferred_username"] in ALL_USERS
                assert assert_claims.get("email") == claims.get("email"), (
                    assert_claims.get("email"),
                    claims.get("email"),
                )
            except (ValueError, AssertionError, KeyError, IndexError, TypeError) as e:
                return self.reply(
                    502,
                    json.dumps({"error": f"invalid upstream identity: {e}"}).encode(),
                    [("Content-Type", "application/json")],
                )
            if path == "/spa":
                return self.reply(200, SPA_HTML.encode(), [("Content-Type", "text/html; charset=utf-8")])
            qs = urllib.parse.parse_qs(parsed.query)
            idle_lbl = qs.get("idle_act", [""])[0]
            if idle_lbl:
                with lock:
                    upstream_arrival_log.append((idle_lbl, time.time()))
                if upstream_hold_label and idle_lbl == upstream_hold_label:
                    upstream_hold_arrived.set()
                    upstream_hold_release.wait(timeout=10.0)
            payload = {
                "ok": True,
                "user": claims["preferred_username"],
                "email": claims["email"],
                "sub": claims["sub"],
                "token_digest": digest(access),
                "path": path,
            }
            return self.reply(200, json.dumps(payload).encode(), [("Content-Type", "application/json")])

        h = {
            k: v
            for k, v in self.headers.items()
            if k.lower()
            not in (
                "accept-encoding",
                "connection",
                "proxy-connection",
                "content-length",
                "transfer-encoding",
            )
        }
        h["Connection"] = "close"
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        data = urllib.parse.parse_qs(body.decode(errors="ignore"))
        form = data.get("grant_type", [""])[0]
        attempt = form == "refresh_token"
        fault = ""
        replica = -1

        if p == config["proxy"]:
            target = config["kc"]
            if attempt:
                fault = pop_fault()
                log_event(
                    "refresh-request",
                    digest(data["refresh_token"][0]),
                    fault or "normal",
                )
        else:
            with lock:
                if REPLICA_COUNT == 1:
                    replica = 0
                elif lb_mode == "cold_b_handoff":
                    if handoff_stage == "login_on_a":
                        replica = 0
                    elif handoff_stage == "land_on_b":
                        cold_b_prior_hits = replica_hits[1]
                        replica = 1
                        handoff_stage = "round_robin"
                    else:
                        replica = seq % REPLICA_COUNT
                        seq += 1
                elif lb_mode.startswith("pin:"):
                    replica = int(lb_mode.split(":", 1)[1]) % REPLICA_COUNT
                else:
                    replica = seq % REPLICA_COUNT
                    seq += 1
                replica_hits[replica] += 1
            target = config["repls"][replica][0]
            h["X-Forwarded-Proto"] = "https"

        arrival_ts = time.time()
        conn = http.client.HTTPConnection("127.0.0.1", target, timeout=20)
        try:
            conn.request(self.command, self.path, body=body or None, headers=h)
            res = conn.getresponse()
            code = res.status
            headers = res.getheaders()
            out = res.read()
        except (OSError, http.client.HTTPException) as e:
            log_event("dial", replica, type(e).__name__)
            return self.reply(502, b"upstream unavailable")
        finally:
            conn.close()
        response_ts = time.time()

        if p == config["proxy"]:
            if form:
                tokens = json.loads(out)
                uname = "-"
                if tokens.get("access_token"):
                    try:
                        c = json.loads(base64.urlsafe_b64decode(tokens["access_token"].split(".")[1] + "=="))
                        uname = c.get("preferred_username", "-")
                        last_token_ts_by_user[uname] = time.time()
                    except Exception:
                        pass
                log_event(
                    "keycloak",
                    form,
                    code,
                    "user",
                    uname,
                    "access",
                    digest(tokens.get("access_token", "")),
                    "refresh",
                    digest(tokens.get("refresh_token", "")),
                    "expires_in",
                    tokens.get("expires_in"),
                    tokens.get("error", ""),
                )
            if attempt and code == 200 and fault == "hold":
                Path("consumed").write_text("yes")
                for _ in range(300):
                    if not Path("consumed").exists():
                        break
                    time.sleep(0.05)
        else:
            set_cookies = [v for k, v in headers if k.lower() == "set-cookie"]
            location = next((v for k, v in headers if k.lower() == "location"), "")
            host_hdr = self.headers.get("Host", "")
            with lock:
                if (
                    lb_mode == "cold_b_handoff"
                    and handoff_stage == "login_on_a"
                    and host_hdr.startswith("app.")
                    and path == "/.pomerium/callback/"
                    and code == 302
                ):
                    handoff_stage = "land_on_b"
                idle_lbl = urllib.parse.parse_qs(parsed.query).get("idle_act", [""])[0]
                edge_log.append(
                    {
                        "ts": arrival_ts,
                        "resp_ts": response_ts,
                        "label": idle_lbl,
                        "replica": replica + 1,
                        "host": host_hdr.split(":")[0],
                        "method": self.command,
                        "path": path,
                        "status": code,
                        "redirect_target": safe_url(location),
                        "clears_session_cookie": has_clearing_set_cookie(set_cookies),
                    }
                )
            log_event("edge", replica + 1, self.command, path, code)
            headers = list(headers) + [("X-LB-Replica", str(replica + 1))]
        self.reply(code, out, headers)


servers = []
processes = {}


def listen():
    if topology == "ha":
        gcs_handler = H.make_gcs_proxy_handler(
            config["gs"],
            bucket_requests,
            session_commits,
            last_grant_write,
            limits,
            use_wall_time=True,
            enforce_all_keys=True,
            bucket_ops=bucket_ops,
        )
        upstream = Server(("127.0.0.1", rate_port), gcs_handler)
        servers.append(upstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()

    ctrl_srv = Server(("127.0.0.1", CTRL), ControlHandler)
    servers.append(ctrl_srv)
    threading.Thread(target=ctrl_srv.serve_forever, daemon=True).start()

    for p in [config["proxy"], config["app"], P]:
        bind_host = "0.0.0.0" if p == config["proxy"] else "127.0.0.1"
        s = Server((bind_host, p), Handler)
        if p == P:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain("cert.pem", "key.pem")
            s.socket = tls.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)


def inspect_sock_path(n):
    return H.inspect_sock_path(config["prefix"], n)


def standalone_db_path():
    return B / "standalone-state.db"


def state_dsn_for_replica():
    if topology == "standalone":
        return f"file://{standalone_db_path()}"
    return f"gs://{config['bucket']}?access_id=-"


def list_live_store_objects(logical_prefix):
    """Query authoritative store directly (outside proxy telemetry) for live object keys."""
    if topology == "standalone":
        p = standalone_db_path()
        if not p.exists():
            return []
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5.0)
        try:
            rows = con.execute(
                "SELECT key FROM state_objects WHERE key LIKE ?",
                (logical_prefix + "%",),
            ).fetchall()
            return [r[0] for r in rows]
        finally:
            con.close()
    import urllib.request
    full_prefix = f"e2e/{logical_prefix}"
    q = endpoint(config["gs"]) + f"/storage/v1/b/{config['bucket']}/o?prefix={urllib.parse.quote(full_prefix)}"
    with urllib.request.urlopen(q, timeout=6) as resp:
        return [o["name"] for o in json.load(resp).get("items", [])]


def summarize_bucket_ops(start_idx, end_idx=None):
    ops = bucket_ops[start_idx:end_idx]
    bg_crl = {"reads": 0, "writes": 0, "lists": 0, "deletes": 0}
    bg_idle_sweep = {"reads": 0, "lists": 0, "deletes": 0}
    req = {"reads": 0, "writes": 0, "new_objects": 0, "lists": 0, "deletes": 0, "session_writes": 0, "idle_writes": 0, "grant_writes": 0}
    for op in ops:
        obj = op["obj"]
        pref = op["prefix"]
        is_crl = ("revocations" in obj) or ("revocations" in pref)
        # Background idle sweep lists epoch prefix "e2e/idle/<epoch>/" (2 slashes after trim),
        # whereas request-path per-session idle list/prune uses "e2e/idle/<epoch>/<sid>/" (3 slashes).
        is_bg_idle_list = (
            op["is_list"]
            and pref.startswith("e2e/idle/")
            and pref.rstrip("/").count("/") == 2
        )
        is_bg_idle_delete = (
            op["method"] == "DELETE"
            and "/idle/" in obj
        )
        if is_crl:
            if op["is_list"]:
                bg_crl["lists"] += 1
            elif op["method"] in ("GET", "HEAD"):
                bg_crl["reads"] += 1
            elif op["method"] == "DELETE":
                bg_crl["deletes"] += 1
            elif op["method"] in ("POST", "PUT"):
                bg_crl["writes"] += 1
            continue
        if is_bg_idle_list:
            bg_idle_sweep["lists"] += 1
            continue
        if is_bg_idle_delete:
            bg_idle_sweep["deletes"] += 1
            continue
        if op["is_list"]:
            req["lists"] += 1
        elif op["method"] in ("GET", "HEAD"):
            req["reads"] += 1
        elif op["method"] == "DELETE":
            req["deletes"] += 1
        elif op["method"] in ("POST", "PUT"):
            req["writes"] += 1
            if op["status"] in (200, 201):
                if op["if_none_match"]:
                    req["new_objects"] += 1
                if "/sessions/" in obj:
                    req["session_writes"] += 1
                elif "/idle/" in obj:
                    req["idle_writes"] += 1
                elif "/grants/" in obj:
                    req["grant_writes"] += 1
    return req, bg_crl, bg_idle_sweep


def start(n, cookie_expire="8h", strict_idle=""):
    a, g, h = config["repls"][n]
    prefix = "e2e-broken" if (control_mode == "split-prefix" and n == 1) else "e2e"
    idle_line = f"state_strict_idle_timeout: {strict_idle}\n" if strict_idle else ""
    prefix_line = f"state_storage_prefix: {prefix}\n" if topology == "ha" else ""
    conf = f"""address: 127.0.0.1:{a}
grpc_address: 127.0.0.1:{g}
health_check_addr: 127.0.0.1:{h}
insecure_server: true
authenticate_service_url: https://authenticate.localhost.pomerium.io:{P}
authenticate_internal_service_url: http://127.0.0.1:{a}
idp_provider: oidc
idp_provider_url: http://127.0.0.1:{config["proxy"]}/realms/pomerium-e2e
idp_client_id: pomerium
idp_client_secret: {config["kcsecret"]}
idp_scopes: [openid,profile,email]
shared_secret: {shared}
cookie_secret: {cookie_secret}
cookie_expire: {cookie_expire}
{idle_line}pass_identity_headers: true
databroker_storage_type: none
state_storage_dsn: "{state_dsn_for_replica()}"
{prefix_line}state_revocation_sync_interval: 500ms
state_revocation_max_staleness: 4s
inspect_socket_path: {inspect_sock_path(n)}
runtime_flags:
  product_analytics: false
routes:
  - from: https://app.localhost.pomerium.io:{P}
    to: http://127.0.0.1:{config["app"]}
    set_request_headers:
      X-Review-Token: "$pomerium.access_token"
    policy:
      - allow:
          and:
            - authenticated_user: true
"""
    H.start_replica(B, config["prefix"], config["repls"], rate_port, processes, n, conf)


def stop(n, kill=False):
    H.stop_replica(processes, config["repls"], n, kill=kill)


def ready_statuses():
    return H.ready_statuses(config["repls"])


def browser(*cmd_args, timeout=90):
    return H.browser_cmd(config["prefix"], *cmd_args, timeout=timeout)


def run_js(name, code, timeout=90):
    p = Path(f"js_{name}.js")
    p.write_text(code)
    out = browser("run-code", "--filename", str(p), timeout=timeout)
    m = re.search(r"### Result\s*\n(.*)", out, re.S)
    if not m:
        raise RuntimeError(f"Could not parse playwright-cli result for {name}:\n{out}")
    raw = m.group(1).strip()
    val = json.loads(raw)
    if isinstance(val, str):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val
    return val


def open_browser():
    H.open_chrome(config["prefix"])


def set_lb(mode_str):
    global lb_mode, handoff_stage, cold_b_prior_hits
    with lock:
        lb_mode = mode_str
        if mode_str == "cold_b_handoff":
            handoff_stage = "login_on_a"
            cold_b_prior_hits = None
            replica_hits[:] = [0] * REPLICA_COUNT


def check_no_legacy_databroker():
    H.check_no_legacy_databroker(B, config["prefix"], count=REPLICA_COUNT)


def run_journeys():
    failures = []

    def record_failure(name, msg):
        print(f"FAIL {name}: {msg}", flush=True)
        failures.append((name, msg))

    # ------------------------------------------------------------------
    # Journey 1: Unauthenticated JSON vs Navigation
    # ------------------------------------------------------------------
    print("\n=== Journey 1: Unauthenticated JSON vs Navigation ===", flush=True)
    set_lb("round_robin")
    ev0 = len(events)
    res1 = run_js(
        "j1_unauth",
        f"""async (page) => {{
          await page.context().clearCookies();
          const api = await page.context().request.get("https://app.localhost.pomerium.io:{P}/api/me", {{
            headers: {{ Accept: "application/json" }},
            maxRedirects: 0,
          }});
          const nav = await page.context().request.get("https://app.localhost.pomerium.io:{P}/spa", {{
            headers: {{ Accept: "text/html,application/xhtml+xml" }},
            maxRedirects: 0,
          }});
          const rawLoc = nav.headers()["location"] || "";
          const navTarget = rawLoc ? (() => {{ const u = new URL(rawLoc); return u.origin + u.pathname; }})() : "";
          return JSON.stringify({{
            apiStatus: api.status(),
            apiCT: api.headers()["content-type"] || "",
            apiHasLocation: Boolean(api.headers()["location"]),
            navStatus: nav.status(),
            navRedirectTarget: navTarget,
          }});
        }}""",
    )
    nav_target1 = res1["navRedirectTarget"]
    safe_res1 = {
        "apiStatus": res1["apiStatus"],
        "apiCT": res1["apiCT"],
        "apiHasLocation": res1["apiHasLocation"],
        "navStatus": res1["navStatus"],
        "navRedirectTarget": nav_target1,
    }
    print("unauth JSON vs nav:", safe_res1, flush=True)
    assert res1["apiStatus"] == 401, safe_res1
    assert "application/json" in res1["apiCT"], safe_res1
    assert not res1["apiHasLocation"], safe_res1
    assert res1["navStatus"] == 302, safe_res1
    assert nav_target1 == f"https://authenticate.localhost.pomerium.io:{P}/.pomerium/sign_in", safe_res1
    assert not count_events(ev0, "keycloak"), "unauth probes must not hit Keycloak token endpoint"
    print("PASS journey-1-unauth-json-vs-nav", flush=True)

    # ------------------------------------------------------------------
    # Journey 2: Login + Boot Fan-out + Warm 0 Bucket Calls
    # - HA: first proves stickiness-free rotating callbacks+landing across 1/2/3,
    #       then proves A -> cold B landing + boot fan-out across A/B/C + 0 request-driven bucket calls.
    # - Standalone: proves real Chrome login -> /spa + boot fan-out on single file:// SQLite WAL backend 1.
    # ------------------------------------------------------------------
    if topology == "ha" and control_mode == "none":
        print("\n=== Journey 2a [HA]: Stickiness-Free Rotating Login (Callbacks + First /spa Rotated Across 1/2/3) ===", flush=True)
        set_lb("round_robin")
        ev2a = len(events)
        edge2a = len(edge_log)
        res2a = run_js(
            "j2a_rotating_login",
            f"""async (page) => {{
              await page.context().clearCookies();
              await page.goto("https://app.localhost.pomerium.io:{P}/spa");
              await page.getByRole("textbox", {{ name: "Username or email" }}).fill({json.dumps(config["user"])});
              await page.getByRole("textbox", {{ name: "Password" }}).fill({json.dumps(config["pw"])});
              await page.getByRole("button", {{ name: "Sign In" }}).click();
              await page.waitForURL("https://app.localhost.pomerium.io:{P}/spa", {{ timeout: 15000 }});
              await page.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }});
              const boot = await page.evaluate(() => window.__SPA_BOOT);
              return JSON.stringify({{ boot }});
            }}""",
        )
        j2a_edges = edge_log[edge2a:]
        rot_seq = [(e["replica"], e["host"], e["path"], e["status"]) for e in j2a_edges]
        oauth_cb = next(e for e in j2a_edges if e["path"] == "/oauth2/callback")
        app_cb = next(e for e in j2a_edges if e["path"] == "/.pomerium/callback/")
        first_spa = next(e for e in j2a_edges if e["host"] == "app.localhost.pomerium.io" and e["path"] == "/spa" and e["status"] == 200)
        cb_and_spa_backends = [oauth_cb["replica"], app_cb["replica"], first_spa["replica"]]
        print(
            f"stickiness-free login sequence: {rot_seq}\n"
            f"  callback+landing backends [oauth2/callback, .pomerium/callback/, /spa]: {cb_and_spa_backends}",
            flush=True,
        )
        assert len(count_events(ev2a, "keycloak authorization_code 200")) == 1
        assert len(set(cb_and_spa_backends)) >= 2, f"callbacks+landing did not rotate across backends: {cb_and_spa_backends}"
        assert all(x["status"] == 200 and x["body"]["email"] == "casey@example.test" for x in res2a["boot"])
        assert set(x["replica"] for x in res2a["boot"]) == EXPECTED_REPLICAS
        print("PASS journey-2a-stickiness-free-rotating-login", flush=True)

        # Restart fresh replicas so Journey 2b tests a truly COLD Replica B (0 prior hits, empty SQLite)
        for i in range(REPLICA_COUNT):
            stop(i)
        for i in range(REPLICA_COUNT):
            start(i)
        assert ready_statuses() == [200] * REPLICA_COUNT

    print(
        "\n=== Journey 2: "
        + (
            "Login on A -> Cold B Landing -> Boot Fan-out A/B/C + Warm 0 Bucket Calls ==="
            if topology == "ha"
            else "Standalone Login -> Boot Fan-out (file:// SQLite WAL, Backend 1) ==="
        ),
        flush=True,
    )
    set_lb("cold_b_handoff" if topology == "ha" else "round_robin")
    ev2 = len(events)
    edge2 = len(edge_log)
    t_login_start = time.monotonic()
    res2 = run_js(
        "j2_cold_b",
        f"""async (page) => {{
          await page.context().clearCookies();
          await page.goto("https://app.localhost.pomerium.io:{P}/spa");
          await page.getByRole("textbox", {{ name: "Username or email" }}).fill({json.dumps(config["user"])});
          await page.getByRole("textbox", {{ name: "Password" }}).fill({json.dumps(config["pw"])});
          await page.getByRole("button", {{ name: "Sign In" }}).click();
          await page.waitForURL("https://app.localhost.pomerium.io:{P}/spa", {{ timeout: 15000 }});
          await page.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }});
          const boot = await page.evaluate(() => window.__SPA_BOOT);
          const cookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
          return JSON.stringify({{
            url: page.url(),
            boot,
            cookieNames: cookies.map((c) => c.name),
          }});
        }}""",
    )
    login_elapsed = round(time.monotonic() - t_login_start, 3)
    j2_edges = edge_log[edge2:]
    login_seq = [(e["replica"], e["host"], e["path"], e["status"]) for e in j2_edges]
    print(f"login+boot elapsed={login_elapsed}s topology={topology} cold_b_prior_hits={cold_b_prior_hits}", flush=True)
    print("actual replica sequence:", login_seq, flush=True)

    auth_codes = count_events(ev2, "keycloak authorization_code 200")
    assert len(auth_codes) == 1, f"expected 1 auth code exchange, got {len(auth_codes)}"
    assert not count_events(ev2, "refresh-request"), "unexpected refresh at login"
    initial_token = auth_codes[0].split()[7]

    spa_landings = [e for e in j2_edges if e["host"] == "app.localhost.pomerium.io" and e["path"] == "/spa" and e["status"] == 200]
    assert len(spa_landings) == 1, f"expected 1 /spa 200 landing, got {spa_landings}"
    if topology == "ha":
        assert cold_b_prior_hits == 0, f"Replica B was not cold before landing! prior_hits={cold_b_prior_hits}"
        assert spa_landings[0]["replica"] == 2, f"expected cold landing on Replica 2 (B), got {spa_landings[0]}"
        cb_idx = next(i for i, e in enumerate(j2_edges) if e["path"] == "/.pomerium/callback/")
        pre_landing_replicas = {e["replica"] for e in j2_edges[: cb_idx + 1]}
        assert pre_landing_replicas == {1}, f"expected login/callback solely on Replica 1 (A), got {pre_landing_replicas}"
    else:
        assert spa_landings[0]["replica"] == 1

    boot = res2["boot"]
    boot_replicas = [x["replica"] for x in boot]
    print("first-page-load SPA boot fan-out replicas:", boot_replicas, flush=True)
    assert len(boot) == 6, boot
    assert all(x["status"] == 200 for x in boot), boot
    assert all(
        x["body"]["user"] == "casey"
        and x["body"]["email"] == "casey@example.test"
        and x["body"]["token_digest"] == initial_token
        for x in boot
    ), boot
    assert set(boot_replicas) == EXPECTED_REPLICAS, f"boot fan-out mismatch: {boot_replicas} vs {EXPECTED_REPLICAS}"
    assert "_pomerium" in res2["cookieNames"], res2["cookieNames"]

    # Warm-path zero request-driven bucket calls check
    set_lb("round_robin")
    bucket_mark = len(bucket_ops)
    warm_res = run_js(
        "j2_warm",
        """async (page) => {
          const out = await page.evaluate(async () => {
            return await Promise.all(Array.from({length: 9}, (_, i) =>
              fetch(`/api/data?warm=${i}`, {
                headers: { Accept: "application/json" },
                credentials: "same-origin",
                redirect: "manual",
              }).then(async (r) => ({
                status: r.status,
                replica: Number(r.headers.get("x-lb-replica") || "0"),
                body: await r.json(),
              }))
            ));
          });
          return JSON.stringify(out);
        }""",
    )
    req_warm, bg_warm, bg_idle_warm = summarize_bucket_ops(bucket_mark)
    print(
        f"warm 9 fetches replicas={[x['replica'] for x in warm_res]} "
        f"request_driven_bucket={req_warm} background_crl={bg_warm} background_idle_sweep={bg_idle_warm}",
        flush=True,
    )
    assert all(x["status"] == 200 and x["body"]["email"] == "casey@example.test" for x in warm_res), warm_res
    assert set(x["replica"] for x in warm_res) == EXPECTED_REPLICAS
    if topology == "ha":
        assert req_warm["reads"] == 0 and req_warm["writes"] == 0 and req_warm["lists"] == 0, req_warm
        assert bg_idle_warm["lists"] == 0, f"idle sweeper must be dormant when strict idle is off: {bg_idle_warm}"
    print("PASS journey-2-login-boot-and-warm-zero-calls", flush=True)

    # ------------------------------------------------------------------
    # Journey 3: Concurrent Tabs + Tab Reload
    # ------------------------------------------------------------------
    print("\n=== Journey 3: Concurrent Tabs + Tab Reload ===", flush=True)
    ev3 = len(events)
    res3 = run_js(
        "j3_tabs",
        f"""async (page) => {{
          const ctx = page.context();
          const tab2 = await ctx.newPage();
          const tab3 = await ctx.newPage();
          await Promise.all([
            tab2.goto("https://app.localhost.pomerium.io:{P}/spa"),
            tab3.goto("https://app.localhost.pomerium.io:{P}/spa"),
          ]);
          await Promise.all([
            tab2.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }}),
            tab3.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }}),
          ]);
          const burst = (p, label) => p.evaluate((lbl) =>
            Promise.all(Array.from({{length: 6}}, (_, i) =>
              fetch(`/api/data?tab=${{lbl}}&i=${{i}}`, {{
                headers: {{ Accept: "application/json" }},
                credentials: "same-origin",
                redirect: "manual",
              }}).then(async (r) => ({{
                status: r.status,
                replica: Number(r.headers.get("x-lb-replica") || "0"),
                body: await r.json(),
              }}))
            )), label);
          const [b1, b3, reloadBoot] = await Promise.all([
            burst(page, "tab1"),
            burst(tab3, "tab3"),
            (async () => {{
              await tab2.reload({{ waitUntil: "load" }});
              await tab2.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }});
              return await tab2.evaluate(() => window.__SPA_BOOT);
            }})(),
          ]);
          await tab3.close();
          return JSON.stringify({{ b1, b3, reloadBoot, openPages: ctx.pages().length }});
        }}""",
    )
    all3 = res3["b1"] + res3["b3"] + res3["reloadBoot"]
    reps3 = [x["replica"] for x in all3]
    print(f"concurrent tabs + tab reload: {len(all3)}/18 ok replicas={dict(collections.Counter(reps3))} open_tabs={res3['openPages']}", flush=True)
    assert len(all3) == 18 and all(x["status"] == 200 and x["body"]["email"] == "casey@example.test" for x in all3), (
        f"concurrent tabs + tab reload unexpected statuses: {collections.Counter(x['status'] for x in all3)}"
    )
    assert set(reps3) == EXPECTED_REPLICAS
    assert not count_events(ev3, "keycloak authorization_code"), "hidden re-login during concurrent tabs/tab reload"
    print("PASS journey-3-concurrent-tabs-and-reload", flush=True)

    # ------------------------------------------------------------------
    # Journey 4: Wake After Access-Token Expiry With 100 Requests (1 IdP rotation)
    # ------------------------------------------------------------------
    print("\n=== Journey 4: Wake After Access-Token Expiry With 100 Browser Requests ===", flush=True)
    sleep_for = max(0.0, last_token_ts_by_user["casey"] + 16.5 - time.time())
    print(f"sleeping {sleep_for:.2f}s past 15s Keycloak access-token expiry...", flush=True)
    time.sleep(sleep_for)
    ev4 = len(events)
    assert not count_events(ev2, "refresh-request"), "unexpected background refresh before wake"
    t4 = time.monotonic()
    res4 = run_js(
        "j4_wake100",
        """async (page) => {
          const pages = page.context().pages();
          const tab1 = pages[0];
          const tab2 = pages[1] || pages[0];
          const fire = (p, offset, count) => p.evaluate(({off, cnt}) =>
            Promise.all(Array.from({length: cnt}, (_, i) =>
              fetch(`/api/data?wake=${off + i}`, {
                headers: { Accept: "application/json" },
                credentials: "same-origin",
                redirect: "manual",
              }).then(async (r) => ({
                status: r.status,
                replica: Number(r.headers.get("x-lb-replica") || "0"),
                body: r.status === 200 ? await r.json() : await r.text(),
              }))
            )), {off: offset, cnt: count});
          const [a, b] = await Promise.all([fire(tab1, 0, 50), fire(tab2, 50, 50)]);
          return JSON.stringify([...a, ...b]);
        }""",
    )
    wake_elapsed = round(time.monotonic() - t4, 3)
    refreshes4 = count_events(ev4, "refresh-request")
    kc_ref4 = count_events(ev4, "keycloak refresh_token 200")
    auth4 = count_events(ev4, "keycloak authorization_code")
    digests4 = {x["body"]["token_digest"] for x in res4 if x["status"] == 200}
    reps4 = collections.Counter(x["replica"] for x in res4)
    print(
        f"wake-100: {sum(1 for x in res4 if x['status'] == 200)}/100 200 in {wake_elapsed}s, "
        f"replicas={dict(reps4)}, refresh_requests={len(refreshes4)}, rotated_digests={digests4}",
        flush=True,
    )
    assert len(res4) == 100 and all(x["status"] == 200 for x in res4), collections.Counter(x["status"] for x in res4)
    assert all(x["body"]["email"] == "casey@example.test" for x in res4)
    assert len(digests4) == 1 and next(iter(digests4)) != initial_token, (initial_token, digests4)
    assert set(reps4.keys()) == EXPECTED_REPLICAS
    assert len(refreshes4) == 1 and len(kc_ref4) == 1, (len(refreshes4), len(kc_ref4))
    assert len(auth4) == 0, "hidden re-login during 100-request wake"
    assert wake_elapsed < 15.0, f"wake-100 exceeded bounded wait: {wake_elapsed}s"
    rotated_casey_token = next(iter(digests4))
    print("PASS journey-4-wake-100-requests", flush=True)

    # ------------------------------------------------------------------
    # Journey 5: Separate Many-User Herd (6 real Keycloak users in 6 isolated Chrome contexts)
    # ------------------------------------------------------------------
    print("\n=== Journey 5: Separate Many-User Herd (6 Isolated Chrome Contexts) ===", flush=True)
    ev5_login = len(events)
    herd_init = run_js(
        "j5_herd_login_and_wake",
        f"""async (page) => {{
          const browserObj = page.context().browser();
          const users = {json.dumps(HERD_USERS)};
          const pw = {json.dumps(config["pw"])};
          const contexts = [];
          const pages = [];
          const initialTokens = {{}};
          for (const u of users) {{
            const ctx = await browserObj.newContext({{ ignoreHTTPSErrors: true }});
            const p = await ctx.newPage();
            await p.goto("https://app.localhost.pomerium.io:{P}/spa");
            await p.getByRole("textbox", {{ name: "Username or email" }}).fill(u);
            await p.getByRole("textbox", {{ name: "Password" }}).fill(pw);
            await p.getByRole("button", {{ name: "Sign In" }}).click();
            await p.waitForURL("https://app.localhost.pomerium.io:{P}/spa", {{ timeout: 15000 }});
            await p.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }});
            const boot = await p.evaluate(() => window.__SPA_BOOT);
            if (!boot.every((x) => x.status === 200 && x.body.user === u && x.body.email === `${{u}}@example.test`)) {{
              throw new Error(`Herd user ${{u}} boot identity mismatch: ` + JSON.stringify(boot));
            }}
            initialTokens[u] = boot[0].body.token_digest;
            contexts.push(ctx);
            pages.push({{ u, p }});
          }}
          // Wait past 15s Keycloak access-token expiry for ALL 6 herd users
          await new Promise((r) => setTimeout(r, 16500));
          const markResp = await fetch("http://127.0.0.1:{CTRL}/edge-count");
          const mark = await markResp.json();
          const wakeStart = Date.now();
          const wakeAll = await Promise.all(pages.map(async ({{ u, p }}) => {{
            const res = await p.evaluate((uname) =>
              Promise.all(Array.from({{length: 6}}, (_, i) =>
                fetch(`/api/data?herd=${{uname}}&i=${{i}}`, {{
                  headers: {{ Accept: "application/json" }},
                  credentials: "same-origin",
                  redirect: "manual",
                }}).then(async (r) => ({{
                  status: r.status,
                  replica: Number(r.headers.get("x-lb-replica") || "0"),
                  body: r.status === 200 ? await r.json() : await r.text(),
                }}))
              )), u);
            return {{ u, res }};
          }}));
          const wakeMs = Date.now() - wakeStart;
          for (const ctx of contexts) {{
            await ctx.close();
          }}
          return JSON.stringify({{ initialTokens, wakeAll, wakeMs, eventMark: mark.event_count }});
        }}""",
        timeout=120,
    )
    wake_ev_mark = herd_init["eventMark"]
    herd_refreshes = count_events(wake_ev_mark, "refresh-request")
    herd_kc_ref = count_events(wake_ev_mark, "keycloak refresh_token 200")
    herd_auth_wake = count_events(wake_ev_mark, "keycloak authorization_code")
    herd_auth_login = count_events(ev5_login, "keycloak authorization_code 200")
    all_herd_reps = collections.Counter()
    rotated_herd_digests = {}
    for entry in herd_init["wakeAll"]:
        u = entry["u"]
        rows = entry["res"]
        assert len(rows) == 6 and all(x["status"] == 200 for x in rows), (u, rows)
        assert all(x["body"]["user"] == u and x["body"]["email"] == f"{u}@example.test" for x in rows), (u, rows)
        digs = {x["body"]["token_digest"] for x in rows}
        assert len(digs) == 1 and next(iter(digs)) != herd_init["initialTokens"][u], (u, herd_init["initialTokens"][u], digs)
        rotated_herd_digests[u] = next(iter(digs))
        for x in rows:
            all_herd_reps[x["replica"]] += 1
    assert len(set(rotated_herd_digests.values())) == len(HERD_USERS), rotated_herd_digests
    print(
        f"many-user herd: {len(HERD_USERS)} users x 6 = 36/36 200 in {herd_init['wakeMs']}ms, "
        f"replicas={dict(all_herd_reps)}, wake_refreshes={len(herd_refreshes)}, "
        f"distinct_rotated_tokens={len(set(rotated_herd_digests.values()))}",
        flush=True,
    )
    assert len(herd_auth_login) == len(HERD_USERS), len(herd_auth_login)
    assert len(herd_refreshes) == len(HERD_USERS) and len(herd_kc_ref) == len(HERD_USERS), (
        len(herd_refreshes),
        len(herd_kc_ref),
    )
    assert len(herd_auth_wake) == 0, "hidden re-login during many-user herd wake"
    assert set(all_herd_reps.keys()) == EXPECTED_REPLICAS
    print("PASS journey-5-many-user-herd", flush=True)

    # ------------------------------------------------------------------
    # Journey 6: Scale 3 -> 1 -> 3 + Full Replica Replacement (HA) OR Kill & Reopen Same file:// SQLite WAL (Standalone)
    # ------------------------------------------------------------------
    if topology == "ha":
        print("\n=== Journey 6a [HA]: Scale 3 -> 1 -> 3 While SPA Tab Open ===", flush=True)
        ev6a = len(events)
        stop(1)
        stop(2)
        set_lb("pin:0")
        res_scale1 = run_js(
            "j6a_scale1",
            """async (page) => {
              const fetches = await page.evaluate(() =>
                Promise.all(Array.from({length: 6}, (_, i) =>
                  fetch(`/api/data?scale1=${i}`, {
                    headers: { Accept: "application/json" },
                    credentials: "same-origin",
                    redirect: "manual",
                  }).then(async (r) => ({
                    status: r.status,
                    replica: Number(r.headers.get("x-lb-replica") || "0"),
                    email: r.status === 200 ? ((await r.json()).email || "") : "",
                  }))
                ))
              );
              await page.reload({ waitUntil: "load" });
              await page.waitForFunction(() => document.body.dataset.bootReady === "1", { timeout: 15000 });
              const boot = await page.evaluate(() => window.__SPA_BOOT);
              return JSON.stringify({ fetches, boot });
            }""",
        )
        all_s1 = res_scale1["fetches"] + [{"status": x["status"], "replica": x["replica"], "email": x["body"]["email"]} for x in res_scale1["boot"]]
        assert len(all_s1) == 12 and all(x["status"] == 200 and x["email"] == "casey@example.test" for x in all_s1)
        assert set(x["replica"] for x in all_s1) == {1}

        start(1)
        start(2)
        assert ready_statuses() == [200, 200, 200]
        set_lb("round_robin")
        res_scale3 = run_js(
            "j6a_scale3",
            """async (page) => {
              const fetches = await page.evaluate(() =>
                Promise.all(Array.from({length: 9}, (_, i) =>
                  fetch(`/api/data?scale3=${i}`, {
                    headers: { Accept: "application/json" },
                    credentials: "same-origin",
                    redirect: "manual",
                  }).then(async (r) => ({
                    status: r.status,
                    replica: Number(r.headers.get("x-lb-replica") || "0"),
                    email: r.status === 200 ? ((await r.json()).email || "") : "",
                  }))
                ))
              );
              return JSON.stringify(fetches);
            }""",
        )
        reps_s3 = collections.Counter(x["replica"] for x in res_scale3)
        print(f"scale 3->1->3: scale1=12/12 on {{1}}, scale3=9/9 replicas={dict(reps_s3)}", flush=True)
        assert len(res_scale3) == 9 and all(x["status"] == 200 and x["email"] == "casey@example.test" for x in res_scale3)
        assert set(reps_s3.keys()) == {1, 2, 3}
        assert not count_events(ev6a, "keycloak authorization_code"), "hidden re-login during 3->1->3 scale"
        print("PASS journey-6a-scale-3-to-1-to-3", flush=True)

        print("\n=== Journey 6b [HA]: Replica Replacement (All 3 Replicas Wiped While SPA Tab Open) ===", flush=True)
        ev6 = len(events)
        for i in range(3):
            stop(i)
        for i in range(3):
            start(i)
        assert ready_statuses() == [200, 200, 200]
    else:
        print("\n=== Journey 6 [Standalone]: SIGKILL Core+Envoy & Reopen Exact Same file:// SQLite WAL ===", flush=True)
        ev6 = len(events)
        assert standalone_db_path().exists() and standalone_db_path().stat().st_size > 0, "standalone SQLite WAL file missing"
        stop(0, kill=True)
        start(0)
        assert ready_statuses() == [200]
    res6 = run_js(
        "j6_replaced",
        """async (page) => {
          const fetches = await page.evaluate(() =>
            Promise.all(Array.from({length: 9}, (_, i) =>
              fetch(`/api/data?postreplace=${i}`, {
                headers: { Accept: "application/json" },
                credentials: "same-origin",
                redirect: "manual",
              }).then(async (r) => ({
                status: r.status,
                replica: Number(r.headers.get("x-lb-replica") || "0"),
                body: r.status === 200 ? await r.json() : await r.text(),
              }))
            ))
          );
          await page.reload({ waitUntil: "load" });
          await page.waitForFunction(() => document.body.dataset.bootReady === "1", { timeout: 15000 });
          const boot = await page.evaluate(() => window.__SPA_BOOT);
          return JSON.stringify({ fetches, boot });
        }""",
    )
    all6 = res6["fetches"] + res6["boot"]
    reps6 = collections.Counter(x["replica"] for x in all6)
    print(f"post-restart/reopen: {sum(1 for x in all6 if x['status'] == 200)}/15 200, replicas={dict(reps6)}", flush=True)
    assert len(all6) == 15 and all(x["status"] == 200 and x["body"]["email"] == "casey@example.test" for x in all6), all6
    assert set(reps6.keys()) == EXPECTED_REPLICAS
    assert not count_events(ev6, "keycloak authorization_code"), "hidden re-login after restart/reopen"
    print("PASS journey-6-replacement-or-wal-reopen", flush=True)

    # ------------------------------------------------------------------
    # Journey 7: Bucket Outage & Recovery (HA-topology-only)
    # ------------------------------------------------------------------
    if topology == "ha":
        print("\n=== Journey 7 [HA-only]: Bucket Outage & Recovery (503 Preserves Cookie, Same Tab Recovers) ===", flush=True)
        assert ready_statuses() == [200, 200, 200]
        ev7 = len(events)
        pre_outage = run_js(
            "j7_pre",
            f"""async (page) => {{
              const cookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
              const pm = cookies.find((c) => c.name === "_pomerium");
              const digestHex = pm ? await page.evaluate(async (v) => {{
                const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v));
                return Array.from(new Uint8Array(buf)).slice(0, 6).map((b) => b.toString(16).padStart(2, "0")).join("");
              }}, pm.value) : "";
              const res = await page.evaluate(() =>
                Promise.all(Array.from({{length: 3}}, (_, i) =>
                  fetch(`/api/me?preoutage=${{i}}`, {{
                    headers: {{ Accept: "application/json" }},
                    credentials: "same-origin",
                    redirect: "manual",
                  }}).then((r) => r.status)
                ))
              );
              return JSON.stringify({{ statuses: res, hasCookie: Boolean(pm), cookieHash: digestHex }});
            }}""",
        )
        assert pre_outage["statuses"] == [200, 200, 200] and pre_outage["hasCookie"], (
            f"pre-outage precondition failed: statuses={pre_outage['statuses']} hasCookie={pre_outage['hasCookie']}"
        )

        gcs_cname = config["prefix"] + "-gcs"
        subprocess.run(["docker", "pause", gcs_cname], check=True)
        try:
            time.sleep(5.25)
            stale_ready = ready_statuses()
            during_outage = run_js(
                "j7_during",
                f"""async (page) => {{
                  const res = await page.evaluate(() =>
                    Promise.all(Array.from({{length: 3}}, (_, i) =>
                      fetch(`/api/me?duringoutage=${{i}}`, {{
                        headers: {{ Accept: "application/json" }},
                        credentials: "same-origin",
                        redirect: "manual",
                      }}).then((r) => ({{ status: r.status, type: r.type }}))
                    ))
                  );
                  const cookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
                  const pm = cookies.find((c) => c.name === "_pomerium");
                  const digestHex = pm ? await page.evaluate(async (v) => {{
                    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v));
                    return Array.from(new Uint8Array(buf)).slice(0, 6).map((b) => b.toString(16).padStart(2, "0")).join("");
                  }}, pm.value) : "";
                  return JSON.stringify({{ res, hasCookie: Boolean(pm), cookieHash: digestHex }});
                }}""",
            )
        finally:
            subprocess.run(["docker", "unpause", gcs_cname], check=True)

        cookie_preserved = during_outage["hasCookie"] and (during_outage["cookieHash"] == pre_outage["cookieHash"])
        print(
            f"during outage: ready={stale_ready} statuses={[x['status'] for x in during_outage['res']]} "
            f"cookie_preserved={cookie_preserved}",
            flush=True,
        )
        assert stale_ready == [503, 503, 503], stale_ready
        assert [x["status"] for x in during_outage["res"]] == [503, 503, 503], [x["status"] for x in during_outage["res"]]
        assert cookie_preserved, "503 outage mutated or cleared Chrome's _pomerium cookie!"

        # S1 (B9): transient outage staleness auto-recovers without restarting
        # replicas once all shards complete a fresh poll after storage returns.
        deadline_rec = time.time() + 15.0
        while time.time() < deadline_rec:
            if ready_statuses() == [200, 200, 200]:
                break
            time.sleep(0.25)
        assert ready_statuses() == [200, 200, 200], f"replicas did not auto-recover without restart: {ready_statuses()}"

        recovered = run_js(
            "j7_recover",
            """async (page) => {
              const fetches = await page.evaluate(() =>
                Promise.all(Array.from({length: 6}, (_, i) =>
                  fetch(`/api/me?recovered=${i}`, {
                    headers: { Accept: "application/json" },
                    credentials: "same-origin",
                    redirect: "manual",
                  }).then(async (r) => ({
                    status: r.status,
                    replica: Number(r.headers.get("x-lb-replica") || "0"),
                    body: r.status === 200 ? await r.json() : await r.text(),
                  }))
                ))
              );
              await page.reload({ waitUntil: "load" });
              await page.waitForFunction(() => document.body.dataset.bootReady === "1", { timeout: 15000 });
              const boot = await page.evaluate(() => window.__SPA_BOOT);
              return JSON.stringify({ fetches, boot });
            }""",
        )
        all7 = recovered["fetches"] + recovered["boot"]
        print(f"post-outage recovery: {sum(1 for x in all7 if x['status'] == 200)}/12 200, replicas={dict(collections.Counter(x['replica'] for x in all7))}", flush=True)
        assert len(all7) == 12 and all(x["status"] == 200 and x["body"]["email"] == "casey@example.test" for x in all7), all7
        assert set(x["replica"] for x in all7) == {1, 2, 3}
        assert not count_events(ev7, "keycloak authorization_code"), "hidden re-login after outage recovery"
        print("PASS journey-7-outage-and-recovery", flush=True)
    else:
        print("\n=== Journey 7: SKIPPED (HA-topology-only: remote bucket outage/recovery does not apply to standalone file:// SQLite WAL) ===", flush=True)

    # ------------------------------------------------------------------
    # Journey 8: Logout During Refresh (Tab 1 held refresh on A, Tab 2 logs out on B)
    # ------------------------------------------------------------------
    print("\n=== Journey 8: Logout During Refresh (In-Flight Refresh on A vs Logout on B) ===", flush=True)
    sleep_for = max(0.0, last_token_ts_by_user["casey"] + 16.5 - time.time())
    print(f"sleeping {sleep_for:.2f}s past access-token expiry for logout-during-refresh...", flush=True)
    time.sleep(sleep_for)
    Path("consumed").unlink(missing_ok=True)
    Path("fault").write_text("hold")
    ev8 = len(events)
    edge8 = len(edge_log)
    res8 = run_js(
        "j8_logout_during_refresh",
        f"""async (page) => {{
          const ctx = page.context();
          const pages = ctx.pages();
          const tab1 = pages[0];
          const tab2 = pages[1] || await ctx.newPage();

          // Pin refresh fetch to Replica 1 (A)
          await fetch("http://127.0.0.1:{CTRL}/pin?replica=0", {{ method: "POST" }});
          const refreshPromise = tab1.evaluate(() =>
            fetch("/api/data?during=refresh", {{
              headers: {{ Accept: "application/json" }},
              credentials: "same-origin",
              redirect: "manual",
            }}).then(async (r) => ({{
              status: r.status,
              type: r.type,
              replica: Number(r.headers.get("x-lb-replica") || "0"),
              body: await r.text(),
            }}))
          );

          // Wait until Keycloak proxy confirms Replica A's refresh_token POST is held in flight
          const heldResp = await fetch("http://127.0.0.1:{CTRL}/wait-held");
          const held = await heldResp.json();
          if (!held.held) throw new Error("refresh was not held on Keycloak proxy");

          // Pin Tab 2 logout to Replica 2 (B)
          await fetch("http://127.0.0.1:{CTRL}/pin?replica=1", {{ method: "POST" }});
          await tab2.goto("https://app.localhost.pomerium.io:{P}/.pomerium/sign_out", {{ waitUntil: "domcontentloaded" }});

          // Release Replica A's held refresh
          await fetch("http://127.0.0.1:{CTRL}/release-held", {{ method: "POST" }});
          const refreshResult = await refreshPromise;

          // Back to round-robin and verify session was NEVER resurrected
          await fetch("http://127.0.0.1:{CTRL}/pin?replica=rr", {{ method: "POST" }});
          const cookiesAfter = await ctx.cookies("https://app.localhost.pomerium.io:{P}");
          const postFetch = await tab1.evaluate(() =>
            fetch("/api/me?postlogout=1", {{
              headers: {{ Accept: "application/json" }},
              credentials: "same-origin",
              redirect: "manual",
            }}).then((r) => ({{ status: r.status, type: r.type }}))
          );
          await tab1.goto("https://app.localhost.pomerium.io:{P}/spa", {{ waitUntil: "domcontentloaded" }});
          const navUrl = tab1.url();
          await tab2.close();
          return JSON.stringify({{
            refreshResult,
            hasCookieAfter: cookiesAfter.some((c) => c.name === "_pomerium"),
            postFetch,
            navUrl,
          }});
        }}""",
    )
    edges8 = [safe_edge_summary(e) for e in edge_log[edge8:]]
    first_spa_8 = next((e for e in edge_log[edge8:] if e["host"] == "app.localhost.pomerium.io" and e["path"] == "/spa"), None)
    safe_res8 = {
        "refreshStatus": res8["refreshResult"]["status"],
        "refreshReplica": res8["refreshResult"]["replica"],
        "hasCookieAfter": res8["hasCookieAfter"],
        "postFetchStatus": res8["postFetch"]["status"],
        "navFinalPath": safe_url(res8["navUrl"]),
    }
    print(
        "logout-during-refresh:",
        safe_res8,
        "\n   edges8:",
        [(x["replica"], x["host"], x["path"], x["status"], x["redirect_target"]) for x in edges8],
        flush=True,
    )
    assert res8["refreshResult"]["status"] in (401, 403), f"in-flight refresh resurrected revoked session: {safe_res8}"
    assert res8["postFetch"]["status"] in (401, 403), f"post-logout JSON fetch succeeded: {safe_res8}"
    assert not res8["hasCookieAfter"], f"cookie survived logout: {safe_res8}"
    assert first_spa_8 and first_spa_8["status"] == 302 and first_spa_8["redirect_target"] == (
        f"https://authenticate.localhost.pomerium.io:{P}/.pomerium/sign_in"
    ), f"post-logout nav did not redirect 302 to sign_in: {safe_edge_summary(first_spa_8)}"
    assert len(count_events(ev8, "refresh-request")) == 1
    print("PASS journey-8-logout-during-refresh", flush=True)

    # ------------------------------------------------------------------
    # Journeys 9 & 10: Strict Idle Timeout (T=5s) & Absolute Session Expiry (cookie_expire=12s)
    # ------------------------------------------------------------------
    print(f"\n=== Restarting {REPLICA_COUNT} replica(s) with state_strict_idle_timeout=5s, cookie_expire=12s ===", flush=True)
    for i in range(REPLICA_COUNT):
        stop(i)
    for i in range(REPLICA_COUNT):
        start(i, cookie_expire="12s", strict_idle="5s")
    assert ready_statuses() == [200] * REPLICA_COUNT

    # --- Journey 9a: Strict Idle OOO + Crash Stress (A@2.0s commit -> hold A@2.1s -> A@2.7s finishes first -> release A@2.1s last -> KILL A -> hit B (HA) / reopen WAL (standalone) @7.4s, T=5s) ---
    kill_query = "replica=0&reopen=1&cookie_expire=12s&strict_idle=5s" if topology == "standalone" else "replica=0"
    target_after_kill = 0 if topology == "standalone" else 1
    expected_r3_replica = 1 if topology == "standalone" else 2
    print(
        f"\n=== Journey 9a: Strict Idle OOO Response + Crash (A@2.0s -> hold A@2.1s -> A@2.7s -> release A@2.1s last -> "
        f"{'KILL+REOPEN WAL' if topology == 'standalone' else 'KILL A -> B'}@7.4s, T=5s) ===",
        flush=True,
    )
    set_lb("pin:0")
    commit_mark_9a = len(session_commits)
    res9a = run_js(
        "j9a_exact_idle_continuity",
        f"""async (page) => {{
          await page.context().clearCookies();
          await fetch("http://127.0.0.1:{CTRL}/pin?replica=0", {{ method: "POST" }});
          await page.goto("https://app.localhost.pomerium.io:{P}/spa");
          await page.getByRole("textbox", {{ name: "Username or email" }}).fill({json.dumps(config["user"])});
          await page.getByRole("textbox", {{ name: "Password" }}).fill({json.dumps(config["pw"])});
          await page.getByRole("button", {{ name: "Sign In" }}).click();
          await page.waitForURL("https://app.localhost.pomerium.io:{P}/spa", {{ timeout: 15000 }});
          await page.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }});
          const commitInfo = await (await fetch("http://127.0.0.1:{CTRL}/commit-ts")).json();
          const mark = await (await fetch("http://127.0.0.1:{CTRL}/edge-count")).json();
          const t0Ms = commitInfo.ts * 1000;

          const hashCookie = async () => {{
            const cs = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
            const pm = cs.find((c) => c.name === "_pomerium");
            if (!pm) return "";
            return await page.evaluate(async (v) => {{
              const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v));
              return Array.from(new Uint8Array(buf)).slice(0, 6).map((b) => b.toString(16).padStart(2, "0")).join("");
            }}, pm.value);
          }};
          const initialCookieHash = await hashCookie();

          const startFetch = (label) => page.evaluate((lbl) =>
            fetch(`/api/me?idle_act=${{lbl}}`, {{
              headers: {{ Accept: "application/json" }},
              credentials: "same-origin",
              redirect: "manual",
            }}).then(async (resp) => {{
              let email = "";
              if (resp.status === 200) {{
                const j = await resp.json();
                email = j.email || "";
              }}
              return {{
                label: lbl,
                status: resp.status,
                type: resp.type,
                replica: Number(resp.headers.get("x-lb-replica") || "0"),
                email,
                doneMs: Date.now(),
              }};
            }}), label);

          // Hit 1 on Replica 1 (A) near t = 2.0s (0.4T) -> commits session LastAccessedAt synchronously
          await new Promise((r) => setTimeout(r, Math.max(0, t0Ms + 2000 - Date.now())));
          const r1 = await startFetch("a_2.0s");
          const cookie1 = await hashCookie();

          // Arm upstream hold on a_2.1s_held and fire it near t = 2.1s
          await fetch("http://127.0.0.1:{CTRL}/arm-upstream-hold?label=a_2.1s_held", {{ method: "POST" }});
          await new Promise((r) => setTimeout(r, Math.max(0, t0Ms + 2100 - Date.now())));
          const p21 = startFetch("a_2.1s_held");
          const heldResp = await (await fetch("http://127.0.0.1:{CTRL}/wait-upstream-hold")).json();
          if (!heldResp.held) throw new Error("a_2.1s_held was not held at upstream");

          // Fire parallel a_2.7s_fast near t = 2.7s (<1s after 2.0s commit) and let it complete FIRST
          await new Promise((r) => setTimeout(r, Math.max(0, t0Ms + 2700 - Date.now())));
          const r27 = await startFetch("a_2.7s_fast");

          // Now release a_2.1s_held so the OLDER 2.1s response completes LAST in Chrome!
          await fetch("http://127.0.0.1:{CTRL}/release-upstream-hold", {{ method: "POST" }});
          const r21 = await p21;
          const cookieAfterOoo = await hashCookie();

          // Immediately kill Replica 1 (A) (and reopen same WAL file in standalone mode)
          const killInfo = await (await fetch("http://127.0.0.1:{CTRL}/kill-replica?{kill_query}", {{ method: "POST" }})).json();

          // Hit target near t = 7.4s (>5.0s since 2.0s AND >5.0s since 2.1s, <5.0s since 2.7s!)
          await fetch("http://127.0.0.1:{CTRL}/pin?replica={target_after_kill}", {{ method: "POST" }});
          await new Promise((r) => setTimeout(r, Math.max(0, t0Ms + 7400 - Date.now())));
          const r3 = await startFetch("b_7.4s");
          const cookie3 = await hashCookie();

          return JSON.stringify({{
            t0Sec: commitInfo.ts,
            edgeMark: mark.edge_count,
            eventMark: mark.event_count,
            killSec: killInfo.ts,
            dtKillSec: Number((killInfo.ts - commitInfo.ts).toFixed(3)),
            r1,
            r21,
            r27,
            r3,
            cookieRetained1: Boolean(cookie1) && cookie1 === initialCookieHash,
            cookieRetainedAfterOoo: Boolean(cookieAfterOoo) && cookieAfterOoo === initialCookieHash,
            cookieRetained3: Boolean(cookie3) && cookie3 === initialCookieHash,
          }});
        }}""",
    )
    t0_9a = res9a["t0Sec"]
    kill_ts_9a = res9a["killSec"]
    idp_hits_9a = len(count_events(res9a["eventMark"], "keycloak"))
    raw_edges_9a = edge_log[res9a["edgeMark"]:]
    by_label = {e["label"]: e for e in raw_edges_9a if e.get("label")}
    arrival_order = [
        (e["label"], round(e["ts"] - t0_9a, 3))
        for e in sorted(raw_edges_9a, key=lambda x: x["ts"])
    ]
    response_order = [
        (e["label"], round(e["resp_ts"] - t0_9a, 3))
        for e in sorted(raw_edges_9a, key=lambda x: x["resp_ts"])
    ]
    commits_9a_all = [c for c in session_commits[commit_mark_9a:] if c >= t0_9a - 0.5]
    commits_rel_9a = [round(c - t0_9a, 3) for c in commits_9a_all]
    print(f"9a arrival_order  (rel s): {arrival_order}", flush=True)
    print(f"9a response_order (rel s): {response_order} | kill_A={res9a['dtKillSec']}s", flush=True)
    print(f"9a session_commits (rel s): {commits_rel_9a}", flush=True)
    print(
        f"9a results: r1={res9a['r1']['status']} r21={res9a['r21']['status']} r27={res9a['r27']['status']} "
        f"r3={{'status': {res9a['r3']['status']}, 'replica': {res9a['r3']['replica']}, 'email': {res9a['r3']['email']!r}}} "
        f"cookie3={res9a['cookieRetained3']} idp_hits={idp_hits_9a}",
        flush=True,
    )
    if topology == "ha":
        start(0, cookie_expire="12s", strict_idle="5s")
    st_9a, bodies_9a = H.ready_statuses(config["repls"], with_bodies=True)
    assert st_9a == [200] * REPLICA_COUNT, f"post-9a readyz mismatch: statuses={st_9a} bodies={bodies_9a}"

    ok_9a = True
    expected_arr = ["a_2.0s", "a_2.1s_held", "a_2.7s_fast", "b_7.4s"]
    expected_resp = ["a_2.0s", "a_2.7s_fast", "a_2.1s_held", "b_7.4s"]
    if [x[0] for x in arrival_order] != expected_arr:
        record_failure("journey-9a-arrival-order", f"expected arrival order {expected_arr}, got {arrival_order}")
        ok_9a = False
    if [x[0] for x in response_order] != expected_resp:
        record_failure("journey-9a-response-order", f"expected OOO response order {expected_resp}, got {response_order}")
        ok_9a = False
    if all(k in by_label for k in expected_arr):
        g_20_27 = round(by_label["a_2.7s_fast"]["ts"] - by_label["a_2.0s"]["ts"], 3)
        g_21_74 = round(by_label["b_7.4s"]["ts"] - by_label["a_2.1s_held"]["ts"], 3)
        g_27_74 = round(by_label["b_7.4s"]["ts"] - by_label["a_2.7s_fast"]["ts"], 3)
        print(f"9a measured gaps: gap(2.0->2.7)={g_20_27}s (<1s), gap(2.1->7.4)={g_21_74}s (>5s), gap(2.7->7.4)={g_27_74}s (<5s)", flush=True)
        if not (0.0 < g_20_27 < 1.00 and g_21_74 > 5.00 and 0.0 < g_27_74 < 5.00):
            record_failure("journey-9a-gaps", f"gaps out of bounds: 2.0->2.7={g_20_27}s, 2.1->7.4={g_21_74}s, 2.7->7.4={g_27_74}s")
            ok_9a = False
        if not (by_label["a_2.1s_held"]["resp_ts"] <= kill_ts_9a < by_label["b_7.4s"]["ts"]):
            record_failure("journey-9a-kill-order", f"kill_A not between 2.1s resp and 7.4s arrival: kill={res9a['dtKillSec']}s")
            ok_9a = False
    if res9a["r1"]["status"] != 200 or res9a["r21"]["status"] != 200 or res9a["r27"]["status"] != 200:
        record_failure("journey-9a-pre-kill-hits", f"pre-kill hits not all 200: r1={res9a['r1']} r21={res9a['r21']} r27={res9a['r27']}")
        ok_9a = False
    if res9a["r3"]["status"] != 200 or res9a["r3"]["replica"] != expected_r3_replica or res9a["r3"]["email"] != "casey@example.test" or not res9a["cookieRetained3"]:
        record_failure(
            "journey-9a-ooo-cookie-regression",
            f"older 2.1s response completing last regressed idle tracking before kill A! "
            f"r3={{'status': {res9a['r3']['status']}, 'replica': {res9a['r3']['replica']}, 'email': {res9a['r3']['email']!r}}} "
            f"cookie3={res9a['cookieRetained3']} arrival={arrival_order} response={response_order} commits={commits_rel_9a}",
        )
        ok_9a = False
    if idp_hits_9a:
        record_failure("journey-9a-idp", f"unexpected IdP hits during active idle window: count={idp_hits_9a}")
        ok_9a = False
    if ok_9a:
        print("PASS journey-9a-idle-ooo-and-kill-a", flush=True)

    # --- Journey 9a-sub200: Sub-200ms Activity Continuity + Crash (A@2.000s -> A@2.160s -> KILL A -> B/reopened WAL@7.080s, T=5s) ---
    print(
        f"\n=== Journey 9a-sub200: Sub-200ms Activity + Crash (A@2.000s -> A@2.160s -> "
        f"{'KILL+REOPEN WAL' if topology == 'standalone' else 'KILL A -> B'}@7.080s, T=5s) ===",
        flush=True,
    )
    set_lb("pin:0")
    commit_mark_9asub = len(session_commits)
    res9asub = run_js(
        "j9a_sub200_continuity",
        f"""async (page) => {{
          await page.context().clearCookies();
          await fetch("http://127.0.0.1:{CTRL}/pin?replica=0", {{ method: "POST" }});
          await page.goto("https://app.localhost.pomerium.io:{P}/spa");
          await page.getByRole("textbox", {{ name: "Username or email" }}).fill({json.dumps(config["user"])});
          await page.getByRole("textbox", {{ name: "Password" }}).fill({json.dumps(config["pw"])});
          await page.getByRole("button", {{ name: "Sign In" }}).click();
          await page.waitForURL("https://app.localhost.pomerium.io:{P}/spa", {{ timeout: 15000 }});
          await page.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }});
          const commitInfo = await (await fetch("http://127.0.0.1:{CTRL}/commit-ts")).json();
          const mark = await (await fetch("http://127.0.0.1:{CTRL}/edge-count")).json();
          const t0Ms = commitInfo.ts * 1000;

          const hashCookie = async () => {{
            const cs = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
            const pm = cs.find((c) => c.name === "_pomerium");
            if (!pm) return "";
            return await page.evaluate(async (v) => {{
              const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v));
              return Array.from(new Uint8Array(buf)).slice(0, 6).map((b) => b.toString(16).padStart(2, "0")).join("");
            }}, pm.value);
          }};
          const initialCookieHash = await hashCookie();

          const doFetch = (label) => page.evaluate((lbl) =>
            fetch(`/api/me?idle_act=${{lbl}}`, {{
              headers: {{ Accept: "application/json" }},
              credentials: "same-origin",
              redirect: "manual",
            }}).then(async (resp) => {{
              let email = "";
              if (resp.status === 200) {{
                const j = await resp.json();
                email = j.email || "";
              }}
              return {{
                label: lbl,
                status: resp.status,
                replica: Number(resp.headers.get("x-lb-replica") || "0"),
                email,
              }};
            }}), label);

          // Hit 1 on A at t = 2.000s (commits sessions/<sid>.enc)
          await new Promise((r) => setTimeout(r, Math.max(0, t0Ms + 2000 - Date.now())));
          const r1 = await doFetch("a_2.000s");

          // Hit 2 on A at t = 2.160s (< 200ms after Hit 1)
          await new Promise((r) => setTimeout(r, Math.max(0, t0Ms + 2160 - Date.now())));
          const r2 = await doFetch("a_2.160s");

          // Immediately kill Replica A (and reopen WAL in standalone)
          const killInfo = await (await fetch("http://127.0.0.1:{CTRL}/kill-replica?{kill_query}", {{ method: "POST" }})).json();

          // Hit 3 on B (or reopened WAL) at t = 7.080s (>5.0s since 2.000s, <5.0s since 2.160s)
          await fetch("http://127.0.0.1:{CTRL}/pin?replica={target_after_kill}", {{ method: "POST" }});
          await new Promise((r) => setTimeout(r, Math.max(0, t0Ms + 7080 - Date.now())));
          const r3 = await doFetch("b_7.080s");
          const cookie3 = await hashCookie();

          return JSON.stringify({{
            t0Sec: commitInfo.ts,
            edgeMark: mark.edge_count,
            eventMark: mark.event_count,
            killSec: killInfo.ts,
            dtKillSec: Number((killInfo.ts - commitInfo.ts).toFixed(3)),
            r1,
            r2,
            r3,
            cookieRetained3: Boolean(cookie3) && cookie3 === initialCookieHash,
          }});
        }}""",
    )
    t0_sub = res9asub["t0Sec"]
    kill_ts_sub = res9asub["killSec"]
    idp_hits_sub = len(count_events(res9asub["eventMark"], "keycloak"))
    raw_edges_sub = edge_log[res9asub["edgeMark"]:]
    by_lbl_sub = {e["label"]: e for e in raw_edges_sub if e.get("label")}
    arr_sub = [(e["label"], round(e["ts"] - t0_sub, 3)) for e in sorted(raw_edges_sub, key=lambda x: x["ts"])]
    commits_sub = [round(c - t0_sub, 3) for c in session_commits[commit_mark_9asub:] if c >= t0_sub - 0.5]
    print(f"9a-sub200 arrivals (rel s): {arr_sub} | kill_A={res9asub['dtKillSec']}s | session_commits={commits_sub}", flush=True)
    print(
        f"9a-sub200 results: r1={res9asub['r1']['status']} r2={res9asub['r2']['status']} "
        f"r3={{'status': {res9asub['r3']['status']}, 'replica': {res9asub['r3']['replica']}, 'email': {res9asub['r3']['email']!r}}} "
        f"cookie3={res9asub['cookieRetained3']} idp_hits={idp_hits_sub}",
        flush=True,
    )
    if topology == "ha":
        start(0, cookie_expire="12s", strict_idle="5s")
    st_9a, bodies_9a = H.ready_statuses(config["repls"], with_bodies=True)
    assert st_9a == [200] * REPLICA_COUNT, f"post-9a readyz mismatch: statuses={st_9a} bodies={bodies_9a}"

    ok_sub = True
    exp_sub = ["a_2.000s", "a_2.160s", "b_7.080s"]
    if all(k in by_lbl_sub for k in exp_sub):
        g_12 = round(by_lbl_sub["a_2.160s"]["ts"] - by_lbl_sub["a_2.000s"]["ts"], 3)
        g_13 = round(by_lbl_sub["b_7.080s"]["ts"] - by_lbl_sub["a_2.000s"]["ts"], 3)
        g_23 = round(by_lbl_sub["b_7.080s"]["ts"] - by_lbl_sub["a_2.160s"]["ts"], 3)
        print(f"9a-sub200 measured gaps: gap(1->2)={g_12}s (<0.200s), gap(1->3)={g_13}s (>5.0s), gap(2->3)={g_23}s (<5.0s)", flush=True)
        if not (0.0 < g_12 < 0.200 and g_13 > 5.000 and 0.0 < g_23 < 5.000):
            record_failure("journey-9a-sub200-gaps", f"gaps out of bounds: 1->2={g_12}s, 1->3={g_13}s, 2->3={g_23}s")
            ok_sub = False
        if not (by_lbl_sub["a_2.160s"]["resp_ts"] <= kill_ts_sub < by_lbl_sub["b_7.080s"]["ts"]):
            record_failure("journey-9a-sub200-kill-order", f"kill_A not between r2 resp and r3 arrival: kill={res9asub['dtKillSec']}s")
            ok_sub = False
    else:
        record_failure("journey-9a-sub200-labels", f"missing expected labels: got {list(by_lbl_sub.keys())}")
        ok_sub = False
    if res9asub["r1"]["status"] != 200 or res9asub["r2"]["status"] != 200:
        record_failure("journey-9a-sub200-pre-kill", f"pre-kill hits not both 200: r1={res9asub['r1']} r2={res9asub['r2']}")
        ok_sub = False
    if (
        res9asub["r3"]["status"] != 200
        or res9asub["r3"]["replica"] != expected_r3_replica
        or res9asub["r3"]["email"] != "casey@example.test"
        or not res9asub["cookieRetained3"]
    ):
        record_failure(
            "journey-9a-sub200-lost-activity",
            f"sub-200ms real activity at 2.160s was lost before kill A! "
            f"r3={{'status': {res9asub['r3']['status']}, 'replica': {res9asub['r3']['replica']}, 'email': {res9asub['r3']['email']!r}}} "
            f"cookie3={res9asub['cookieRetained3']} arrivals={arr_sub} commits={commits_sub}",
        )
        ok_sub = False
    if idp_hits_sub:
        record_failure("journey-9a-sub200-idp", f"unexpected IdP hits: {idp_hits_sub}")
        ok_sub = False
    if ok_sub:
        print("PASS journey-9a-sub200-activity-and-kill-a", flush=True)

    def fresh_login_spa(tag):
        set_lb("pin:0")
        out = run_js(
            f"login_{tag}",
            f"""async (page) => {{
              await page.context().clearCookies();
              await page.goto("https://app.localhost.pomerium.io:{P}/spa");
              await page.getByRole("textbox", {{ name: "Username or email" }}).fill({json.dumps(config["user"])});
              await page.getByRole("textbox", {{ name: "Password" }}).fill({json.dumps(config["pw"])});
              await page.getByRole("button", {{ name: "Sign In" }}).click();
              await page.waitForURL("https://app.localhost.pomerium.io:{P}/spa", {{ timeout: 15000 }});
              await page.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }});
              const boot = await page.evaluate(() => window.__SPA_BOOT);
              const cookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
              return JSON.stringify({{
                bootOk: boot.every((x) => x.status === 200 && x.body.email === "casey@example.test"),
                hasCookie: cookies.some((c) => c.name === "_pomerium"),
              }});
            }}""",
        )
        assert out["bootOk"] and out["hasCookie"], (tag, out)
        return last_token_ts_by_user["casey"], time.time()

    # --- Journey 9a-burst: 100-Fetch Chrome Burst With Strict Idle T=5s Enabled + Abandoned-Tab Retention Bound ---
    print("\n=== Journey 9a-burst: 100-Fetch Chrome Burst With Strict Idle Enabled (T=5s) + Abandoned-Tab Cleanup (Zero Follow-Up Fetch) ===", flush=True)
    fresh_login_spa("j9ab")
    set_lb("round_robin")
    live_idle_before = len(list_live_store_objects("idle/"))
    ev9ab = len(events)
    t9ab = time.monotonic()
    res9ab_wrap = run_js(
        "j9a_strict_idle_100_burst",
        f"""async (page) => {{
          const tab2 = await page.context().newPage();
          await tab2.goto(page.url());
          await tab2.waitForFunction(() => document.body.dataset.bootReady === "1", {{ timeout: 15000 }});
          const markStart = await (await fetch("http://127.0.0.1:{CTRL}/edge-count")).json();
          const fire = (p, off, cnt) => p.evaluate(({{o, n}}) =>
            Promise.all(Array.from({{length: n}}, (_, i) =>
              fetch(`/api/data?strictidle_burst=${{o + i}}`, {{
                headers: {{ Accept: "application/json" }},
                credentials: "same-origin",
                redirect: "manual",
              }}).then(async (r) => ({{
                status: r.status,
                replica: Number(r.headers.get("x-lb-replica") || "0"),
                email: r.status === 200 ? ((await r.json()).email || "") : "",
              }}))
            )), {{o: off, n: cnt}});
          const [a, b] = await Promise.all([fire(page, 0, 50), fire(tab2, 50, 50)]);
          const markEnd = await (await fetch("http://127.0.0.1:{CTRL}/edge-count")).json();
          // User closes the app tabs and NEVER returns (zero follow-up requests!).
          await tab2.close();
          await page.goto("about:blank");
          return JSON.stringify({{
            rows: [...a, ...b],
            bmarkStart: markStart.bucket_op_count,
            bmarkEnd: markEnd.bucket_op_count,
          }});
        }}""",
    )
    res9ab = res9ab_wrap["rows"]
    burst_idle_elapsed = round(time.monotonic() - t9ab, 3)
    req_9ab, bg_9ab, bg_idle_9ab = summarize_bucket_ops(res9ab_wrap["bmarkStart"], res9ab_wrap["bmarkEnd"])
    live_idle_after_burst = len(list_live_store_objects("idle/"))

    # Measure abandoned-tab cleanup WITHOUT ANY follow-up fetch:
    # Expected bound <= T (5s) + idleSweepInterval (2.5s) + jitter/margin (2.5s) = 10.0s.
    t_abandon = time.monotonic()
    edge_abandon = len(edge_log)
    bmark_abandon = len(bucket_ops)
    cleanup_elapsed = None
    live_idle_after_abandon = live_idle_after_burst
    while time.monotonic() - t_abandon <= 10.0:
        live_idle_after_abandon = len(list_live_store_objects("idle/"))
        if live_idle_after_abandon == 0:
            cleanup_elapsed = round(time.monotonic() - t_abandon, 3)
            break
        time.sleep(0.25)
    if cleanup_elapsed is None:
        cleanup_elapsed = round(time.monotonic() - t_abandon, 3)
    abandon_user_requests = len(edge_log) - edge_abandon
    abandon_ops = bucket_ops[bmark_abandon:]
    abandon_idle_gets = sum(
        1 for op in abandon_ops
        if (not op["is_list"]) and op["method"] in ("GET", "HEAD") and "/idle/" in op["obj"]
    )
    abandon_idle_lists = sum(
        1 for op in abandon_ops
        if op["is_list"] and op["prefix"].startswith("e2e/idle/")
    )
    abandon_idle_deletes = sum(
        1 for op in abandon_ops
        if op["method"] == "DELETE" and "/idle/" in op["obj"]
    )
    reps_9ab = collections.Counter(x["replica"] for x in res9ab)
    print(
        f"strict-idle 100-fetch burst: {sum(1 for x in res9ab if x['status'] == 200)}/100 200 in {burst_idle_elapsed}s, "
        f"replicas={dict(reps_9ab)}, throttled_keys={len(limits)}\n"
        f"  abandoned-tab idle/ retention ({topology}): before={live_idle_before}, right_after_burst={live_idle_after_burst}, "
        f"after_abandon_no_return={live_idle_after_abandon} in {cleanup_elapsed}s (bound <= 10.0s, follow_up_requests={abandon_user_requests})",
        flush=True,
    )
    if topology == "ha":
        print(
            f"  request-driven bucket ops (100-fetch burst): {req_9ab}\n"
            f"  background CRL polls (during burst): {bg_9ab}\n"
            f"  background idle sweep lists (during burst): {bg_idle_9ab}\n"
            f"  abandoned-tab background sweep bucket ops: idle_gets={abandon_idle_gets} (zero-GET target), "
            f"idle_lists={abandon_idle_lists}, idle_deletes={abandon_idle_deletes}",
            flush=True,
        )
    ok_9ab = True
    if len(res9ab) != 100 or not all(x["status"] == 200 and x["email"] == "casey@example.test" for x in res9ab):
        record_failure("journey-9a-burst-statuses", f"strict-idle 100-burst had failures: {collections.Counter(x['status'] for x in res9ab)}")
        ok_9ab = False
    if set(reps_9ab.keys()) != EXPECTED_REPLICAS:
        record_failure("journey-9a-burst-replicas", f"expected replicas {EXPECTED_REPLICAS}, got {dict(reps_9ab)}")
        ok_9ab = False
    if abandon_user_requests != 0:
        record_failure("journey-9a-burst-zero-followup", f"expected 0 user requests during abandoned-tab cleanup, got {abandon_user_requests}")
        ok_9ab = False
    if live_idle_after_burst == 0:
        record_failure("journey-9a-burst-no-markers", "expected >0 idle/ markers right after burst before abandoned-tab cleanup")
        ok_9ab = False
    if live_idle_after_abandon > 0:
        record_failure("journey-9a-burst-abandoned-leak", f"abandoned idle/ markers were NOT swept within 10.0s without user return: remaining={live_idle_after_abandon}")
        ok_9ab = False
    if limits:
        record_failure("journey-9a-burst-rate-limit", f"per-key 1/s write limit violated during strict-idle burst: {limits}")
        ok_9ab = False
    if topology == "ha":
        if req_9ab["new_objects"] > 35:
            record_failure("journey-9a-burst-coalescing", f"expected strong bounded coalescing (<=35 new objects for 100 fetches), got {req_9ab['new_objects']}")
            ok_9ab = False
        if req_9ab["lists"] != 0 or req_9ab["deletes"] != 0:
            record_failure("journey-9a-burst-no-req-scan", f"expected 0 request-path lists/deletes during burst, got lists={req_9ab['lists']} deletes={req_9ab['deletes']}")
            ok_9ab = False
        if abandon_idle_gets != 0:
            record_failure("journey-9a-burst-sweep-gets", f"expected 0 Get calls during key-encoded idle sweep, got {abandon_idle_gets}")
            ok_9ab = False
    if count_events(ev9ab, "keycloak authorization_code"):
        record_failure("journey-9a-burst-relogin", "hidden re-login during strict-idle 100-fetch burst")
        ok_9ab = False
    if ok_9ab:
        print("PASS journey-9a-strict-idle-100-burst", flush=True)

    # --- Journey 9b: Genuinely idle browser past T (>5s since last activity, <12s absolute), JSON page fetch ---
    print("\n=== Journey 9b: Genuinely Idle Browser Past T (JSON page fetch) ===", flush=True)
    _, t_boot_9b = fresh_login_spa("j9b")
    ev9b = len(events)
    edge9b = len(edge_log)
    time.sleep(max(0.0, t_boot_9b + 5.8 - time.time()))
    set_lb("pin:2")
    idle_json = run_js(
        "j9b_idle_json",
        f"""async (page) => {{
          const beforeCookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
          const r = await page.evaluate(() =>
            fetch("/api/me?idle_expired=json", {{
              headers: {{ Accept: "application/json" }},
              credentials: "same-origin",
              redirect: "manual",
            }}).then((resp) => ({{
              status: resp.status,
              type: resp.type,
              replica: Number(resp.headers.get("x-lb-replica") || "0"),
              ct: resp.headers.get("content-type") || "",
              hasLocation: Boolean(resp.headers.get("location")),
            }}))
          );
          const afterCookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
          return JSON.stringify({{
            hadCookieBefore: beforeCookies.some((c) => c.name === "_pomerium"),
            hasCookieAfter: afterCookies.some((c) => c.name === "_pomerium"),
            r,
          }});
        }}""",
    )
    idp_hits_9b = len(count_events(ev9b, "keycloak"))
    edges_9b = [safe_edge_summary(e) for e in edge_log[edge9b:]]
    print(f"9b idle JSON fetch: {idle_json} | edges={edges_9b} | idp_hits={idp_hits_9b}", flush=True)
    ok_9b = True
    if not idle_json["hadCookieBefore"]:
        record_failure("journey-9b-precondition", "cookie already missing before idle JSON fetch")
        ok_9b = False
    if idle_json["r"]["status"] != 401 or idle_json["r"]["type"] != "basic":
        record_failure("journey-9b-idle-json-status", f"expected 401 JSON (not 403/302), got {idle_json['r']}")
        ok_9b = False
    if "application/json" not in idle_json["r"]["ct"]:
        record_failure("journey-9b-idle-json-ct", f"expected application/json content-type, got {idle_json['r']['ct']!r}")
        ok_9b = False
    if idle_json["hasCookieAfter"]:
        record_failure("journey-9b-cookie-clear", "idle-expired JSON response did not clear _pomerium cookie")
        ok_9b = False
    if idp_hits_9b:
        record_failure("journey-9b-idp", f"unexpected IdP hits on idle JSON expiry: count={idp_hits_9b}")
        ok_9b = False
    if ok_9b:
        print("PASS journey-9b-idle-expired-json", flush=True)

    # --- Journey 9c: Genuinely idle browser past T (>5s since last activity, <12s absolute), normal HTML navigation ---
    print("\n=== Journey 9c: Genuinely Idle Browser Past T (Normal HTML Navigation) ===", flush=True)
    _, t_boot_9c = fresh_login_spa("j9c")
    ev9c = len(events)
    edge9c = len(edge_log)
    time.sleep(max(0.0, t_boot_9c + 5.8 - time.time()))
    set_lb("pin:1")
    idle_nav = run_js(
        "j9c_idle_nav",
        f"""async (page) => {{
          const beforeCookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
          const oldVal = (beforeCookies.find((c) => c.name === "_pomerium") || {{}}).value || "";
          const resp = await page.goto("https://app.localhost.pomerium.io:{P}/spa", {{ waitUntil: "domcontentloaded" }});
          const afterCookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
          const newVal = (afterCookies.find((c) => c.name === "_pomerium") || {{}}).value || "";
          const hasLoginForm = (await page.locator('input[name="username"]').count()) > 0;
          return JSON.stringify({{
            hadCookieBefore: Boolean(oldVal),
            hasCookieAfter: Boolean(newVal),
            cookieReplacedOrCleared: Boolean(oldVal) && (newVal !== oldVal),
            finalUrl: page.url(),
            finalStatus: resp ? resp.status() : 0,
            hasLoginForm,
          }});
        }}""",
    )
    idp_hits_9c = len(count_events(ev9c, "keycloak"))
    edges_9c = [safe_edge_summary(e) for e in edge_log[edge9c:]]
    safe_idle_nav = {
        "hadCookieBefore": idle_nav["hadCookieBefore"],
        "hasCookieAfter": idle_nav["hasCookieAfter"],
        "cookieReplacedOrCleared": idle_nav["cookieReplacedOrCleared"],
        "finalPath": safe_url(idle_nav["finalUrl"]),
        "finalStatus": idle_nav["finalStatus"],
        "hasLoginForm": idle_nav["hasLoginForm"],
    }
    print(f"9c idle HTML nav: {safe_idle_nav} | edges={edges_9c} | idp_token_hits={idp_hits_9c}", flush=True)
    ok_9c = True
    first_spa_9c = next((e for e in edge_log[edge9c:] if e["host"] == "app.localhost.pomerium.io" and e["path"] == "/spa"), None)
    safe_first_9c = safe_edge_summary(first_spa_9c)
    if not idle_nav["hadCookieBefore"]:
        record_failure("journey-9c-precondition", "cookie already missing before idle nav")
        ok_9c = False
    if not safe_first_9c or safe_first_9c["status"] != 302 or safe_first_9c["redirect_target"] != f"https://authenticate.localhost.pomerium.io:{P}/.pomerium/sign_in":
        record_failure("journey-9c-idle-nav-redirect", f"expected 302 login redirect on idle HTML nav, got first_edge={safe_first_9c} nav={safe_idle_nav}")
        ok_9c = False
    if not (safe_first_9c and safe_first_9c["clears_session_cookie"]):
        record_failure("journey-9c-cookie-clear", f"idle-expired HTML nav did not emit clearing Set-Cookie on first response: {safe_first_9c}")
        ok_9c = False
    if not idle_nav["cookieReplacedOrCleared"]:
        record_failure("journey-9c-cookie-replaced", "idle-expired cookie value was not cleared/replaced")
        ok_9c = False
    if ok_9c:
        print("PASS journey-9c-idle-expired-nav", flush=True)

    # --- Journey 10: Absolute Session Expiry (cookie_expire=12s) despite continuous activity ---
    print("\n=== Journey 10: Absolute Session Expiry (Active Past Idle Window, Must Expire Past cookie_expire=12s) ===", flush=True)
    t_login_10, _ = fresh_login_spa("j10")
    set_lb("round_robin")
    keepalive_results = []
    for step_t in (2.0, 4.0, 6.0, 8.0, 10.0):
        time.sleep(max(0.0, t_login_10 + step_t - time.time()))
        ka = run_js(
            f"j10_ka_{int(step_t)}",
            f"""async (page) => {{
              const r = await page.evaluate(() =>
                fetch("/api/me?keepalive={int(step_t)}", {{
                  headers: {{ Accept: "application/json" }},
                  credentials: "same-origin",
                  redirect: "manual",
                }}).then(async (resp) => ({{
                  status: resp.status,
                  replica: Number(resp.headers.get("x-lb-replica") || "0"),
                  email: resp.status === 200 ? ((await resp.json()).email || "") : "",
                }}))
              );
              return JSON.stringify(r);
            }}""",
        )
        keepalive_results.append((step_t, ka["status"], ka["replica"], ka["email"]))
    print("10 keepalives (2..10s):", keepalive_results, flush=True)

    # Now wait until 13.0s (> 12s absolute cookie_expire, only 3.0s < 5s since last activity!)
    time.sleep(max(0.0, t_login_10 + 13.0 - time.time()))
    edge10_exp = len(edge_log)
    ev10_exp = len(events)
    abs_res = run_js(
        "j10_abs_expired",
        f"""async (page) => {{
          const beforeCookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
          const jsonResp = await page.evaluate(() =>
            fetch("/api/me?abs_expired=json", {{
              headers: {{ Accept: "application/json" }},
              credentials: "same-origin",
              redirect: "manual",
            }}).then((resp) => ({{
              status: resp.status,
              type: resp.type,
              ct: resp.headers.get("content-type") || "",
            }}))
          );
          const afterJsonCookies = await page.context().cookies("https://app.localhost.pomerium.io:{P}");
          const navResp = await page.goto("https://app.localhost.pomerium.io:{P}/spa", {{ waitUntil: "domcontentloaded" }});
          const hasLoginForm = (await page.locator('input[name="username"]').count()) > 0;
          return JSON.stringify({{
            hadCookieBefore: beforeCookies.some((c) => c.name === "_pomerium"),
            hasCookieAfterJson: afterJsonCookies.some((c) => c.name === "_pomerium"),
            jsonResp,
            navFinalUrl: page.url(),
            navFinalStatus: navResp ? navResp.status() : 0,
            hasLoginForm,
          }});
        }}""",
    )
    idp_hits_10 = len(count_events(ev10_exp, "keycloak"))
    edges_10 = [safe_edge_summary(e) for e in edge_log[edge10_exp:]]
    safe_abs_res = {
        "hadCookieBefore": abs_res["hadCookieBefore"],
        "hasCookieAfterJson": abs_res["hasCookieAfterJson"],
        "jsonResp": abs_res["jsonResp"],
        "navFinalPath": safe_url(abs_res["navFinalUrl"]),
        "navFinalStatus": abs_res["navFinalStatus"],
        "hasLoginForm": abs_res["hasLoginForm"],
    }
    print(f"10 absolute expiry: {safe_abs_res} | edges={edges_10} | idp_token_hits={idp_hits_10}", flush=True)
    ok_10 = True
    if not all(x[1] == 200 and x[3] == "casey@example.test" for x in keepalive_results):
        record_failure("journey-10-keepalives", f"active keepalives before cookie_expire failed: {keepalive_results}")
        ok_10 = False
    if abs_res["jsonResp"]["status"] != 401 or "application/json" not in abs_res["jsonResp"]["ct"]:
        record_failure("journey-10-abs-json", f"expected 401 JSON after absolute cookie_expire, got {abs_res['jsonResp']}")
        ok_10 = False
    first_spa_10 = next((e for e in edge_log[edge10_exp:] if e["host"] == "app.localhost.pomerium.io" and e["path"] == "/spa"), None)
    safe_first_10 = safe_edge_summary(first_spa_10)
    if not safe_first_10 or safe_first_10["status"] != 302 or safe_first_10["redirect_target"] != f"https://authenticate.localhost.pomerium.io:{P}/.pomerium/sign_in":
        record_failure("journey-10-abs-nav", f"expected 302 redirect to sign_in on HTML nav after cookie_expire, got first_edge={safe_first_10} res={safe_abs_res}")
        ok_10 = False
    if abs_res["hasCookieAfterJson"]:
        record_failure("journey-10-cookie-clear", "cookie remained after absolute expiry JSON 401")
        ok_10 = False
    if ok_10:
        print("PASS journey-10-absolute-session-expiry", flush=True)

    # Final invariants & store retention accounting
    check_no_legacy_databroker()
    preflight_429 = [x for x in limits if "_preflight/" in str(x[0])]
    user_429 = [x for x in limits if "_preflight/" not in str(x[0])]
    assert not limits, f"429 rate-limit replies observed: preflight_429={len(preflight_429)} user_429={len(user_429)} details={limits}"
    print(f"throttled key overwrites (grants/sessions/idle): {len(limits)}", flush=True)
    rem_idle = len(list_live_store_objects("idle/"))
    rem_sessions = len(list_live_store_objects("sessions/"))
    rem_grants = len(list_live_store_objects("grants/"))
    if topology == "standalone":
        print(
            f"store retention summary (standalone SQLite WAL): live idle={rem_idle}, sessions={rem_sessions}, grants={rem_grants} "
            f"(background SweepExpiredIdle + local SweepExpired active for idle/sessions/grants)",
            flush=True,
        )
        print(
            "HA-topology-only checks NOT counted as standalone: "
            "rotating-cross-replica-callbacks, cold-B-landing, scale-3-to-1-to-3, bucket-outage-recovery, split-prefix-control",
            flush=True,
        )
    else:
        print(
            f"store retention summary (HA GCS bucket): live idle={rem_idle}, sessions={rem_sessions}, grants={rem_grants} "
            f"(idle/ auto-swept in background with 0 Get calls; HA sessions/ and grants/ rely on bucket lifecycle rules or scheduled SweepExpired — not per-replica O(N) bucket Get scans)",
            flush=True,
        )

    if failures:
        print("\n=== GATE FAILURES SUMMARY ===", flush=True)
        for name, msg in failures:
            print(f" - {name}: {msg}", flush=True)
        raise AssertionError(f"{len(failures)} journey failure(s)")


def on_exit(*_args):
    raise KeyboardInterrupt


signal.signal(signal.SIGTERM, on_exit)
with tempfile.TemporaryDirectory(prefix=config["prefix"] + "-") as tmp:
    B = Path(tmp).resolve()
    os.chdir(B)
    H.verify_embedded_envoy(repo)
    subprocess.run(["go", "build", "-o", B / "pomerium", "./cmd/pomerium"], cwd=repo, check=True)
    subprocess.run(["go", "build", "-o", B / "migrate", "./cmd/pomerium-migrate"], cwd=repo, check=True)
    H.generate_wildcard_cert()
    try:
        provision()
        listen()
        if topology == "standalone":
            subprocess.run(
                [B / "migrate", "init-state"],
                env=dict(
                    os.environ,
                    SHARED_SECRET=shared,
                    STATE_STORAGE_DSN=state_dsn_for_replica(),
                ),
                check=True,
            )
        else:
            prefixes_to_init = ["e2e", "e2e-broken"] if control_mode == "split-prefix" else ["e2e"]
            for pref in prefixes_to_init:
                subprocess.run(
                    [B / "migrate", "init-state"],
                    env=dict(
                        os.environ,
                        SHARED_SECRET=shared,
                        STATE_STORAGE_DSN=state_dsn_for_replica(),
                        STATE_STORAGE_PREFIX=pref,
                        STORAGE_EMULATOR_HOST=f"127.0.0.1:{rate_port}",
                    ),
                    check=True,
                )
        for i in range(REPLICA_COUNT):
            start(i)
        try:
            open_browser()
            print(f"Running Browser SPA Release Gate (topology={topology}, control={control_mode}) against {repo}", flush=True)
            run_journeys()
            print(f"\nALL REAL-CHROME BROWSER SPA GATE JOURNEYS PASSED (topology={topology})!", flush=True)
        except Exception:
            print(
                "recent edge results:",
                [(e["replica"], e["host"], e["path"], e["status"]) for e in edge_log[-20:]],
                flush=True,
            )
            raise
        finally:
            try:
                browser("close")
            except Exception:
                pass
    finally:
        if sys.exc_info()[0]:
            H.dump_pod_errors(B, processes, tail_lines=60)
        H.cleanup_replicas(processes, config["repls"], config["prefix"])
        for server in servers:
            server.shutdown()
            server.server_close()
        clean()
        os.chdir(repo)
