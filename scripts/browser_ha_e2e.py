#!/usr/bin/env python3
"""Browser HA & MCP shared-grant proof through Pomerium + Envoy processes with SQLite WAL or GCS Testbench.

Run: python3 -u scripts/browser_ha_e2e.py [--topology=ha|standalone] /path/to/pomerium [scenario ...]
Scenarios: ha, large-claims, identity-only, browser-mcp, partition, backchannel,
           postcommit, success, expired, 503, drop, timeout, crash, bad-id.
Requires Python 3.11+, Go, OpenSSL, Chrome, Docker and standalone playwright-cli.
"""

import argparse
import base64
import collections
import concurrent.futures
import hashlib
import http.client
import http.server
import json
import os
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import state_ha_harness as H

if not __debug__:
    raise RuntimeError("Run without -O to enable assertions.")
parser = argparse.ArgumentParser(description="Browser HA & MCP Shared-Grant E2E Proof")
parser.add_argument(
    "--topology",
    choices=["ha", "standalone"],
    default="ha",
    help="ha: 3 replicas + private SQLite + GCS Testbench; standalone: 1 replica + file:// SQLite WAL only (no bucket)",
)
parser.add_argument("repo", help="Path to Pomerium repository")
parser.add_argument("scenarios", nargs="*", help="Scenarios to run")
cli_args = parser.parse_args()
topology = cli_args.topology
repo = Path(cli_args.repo).resolve(strict=True)
scenarios = cli_args.scenarios or (
    ["browser-mcp"]
    if topology == "standalone"
    else [
        "ha",
        "large-claims",
        "identity-only",
        "browser-mcp",
        "partition",
        "backchannel",
        "postcommit",
        "success",
        "expired",
    ]
)
REPLICA_COUNT = 1 if topology == "standalone" else 3
EXPECTED_REPLICAS = set(range(1, REPLICA_COUNT + 1))
recovery_rotations = 0
pool = H.PortPool()
port = pool.next
endpoint = H.endpoint
digest = H.digest
run = H.run

suffix = secrets.token_hex(5)
config = {
    "prefix": f"pm-{topology[:2]}-" + suffix,
    "pub": port(),
    "proxy": port(),
    "app": port(),
    "alpha": port(),
    "beta": port(),
    "cb": port(),
    "kc": port(),
    "gs": port() if topology == "ha" else 0,
    "bucket": "rotate-test-" + suffix,
    "kcsecret": secrets.token_hex(16),
    "alpha_secret": secrets.token_hex(16),
    "beta_secret": secrets.token_hex(16),
    "pw": secrets.token_urlsafe(18),
    "user": "casey",
    "viewer2": "morgan",
    "large_user": "largeclaims",
    "repls": [(port(), port(), port()) for _ in range(REPLICA_COUNT)],
}
P = config["pub"]
LABEL_KEY = "pomerium.refresh.e2e"
FAULT_TTL = int(os.environ.get("E2E_FAULT_TTL", "15"))
assert FAULT_TTL >= 5, f"E2E_FAULT_TTL must be >= 5s, got {FAULT_TTL}"
REFRESH_DUE_OFFSET = FAULT_TTL * 0.8 + 0.6
POSTCOMMIT_OFFSET = FAULT_TTL * 0.8 + 1.1
AFTER_EXPIRY_OFFSET = FAULT_TTL + 0.8
EXPIRED_OFFSET = FAULT_TTL + 2.0


def clean():
    H.clean_containers(config["prefix"], LABEL_KEY)


def provision():
    large_groups = [f"eng-team-department-{i:03d}-long-group-name" for i in range(60)]
    realm = {
        "realm": "pomerium-e2e",
        "enabled": True,
        "sslRequired": "none",
        "accessTokenLifespan": FAULT_TTL,
        "revokeRefreshToken": True,
        "refreshTokenMaxReuse": 0,
        "registrationAllowed": False,
        "loginWithEmailAllowed": True,
        "roles": {"realm": [{"name": "clearance-alpha"}]},
        "groups": [{"name": g} for g in large_groups],
        "clients": [
            {
                "clientId": "pomerium",
                "secret": config["kcsecret"],
                "protocol": "openid-connect",
                "publicClient": False,
                "standardFlowEnabled": True,
                "attributes": {
                    "backchannel.logout.url": f"http://host.docker.internal:{config['proxy']}/.pomerium/backchannel_logout",
                    "backchannel.logout.session.required": "true",
                },
                "protocolMappers": [
                    {
                        "name": "groups-mapper",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-group-membership-mapper",
                        "config": {
                            "full.path": "false",
                            "id.token.claim": "true",
                            "access.token.claim": "true",
                            "claim.name": "groups",
                            "userinfo.token.claim": "true",
                        },
                    },
                    {
                        "name": "userinfo-clearance-mapper",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-usermodel-realm-role-mapper",
                        "config": {
                            "multivalued": "true",
                            "id.token.claim": "false",
                            "access.token.claim": "false",
                            "userinfo.token.claim": "true",
                            "claim.name": "userinfo_clearance",
                            "jsonType.label": "String",
                        },
                    },
                ],
                "directAccessGrantsEnabled": False,
                "redirectUris": [
                    f"https://authenticate.localhost.pomerium.io:{config['pub']}/oauth2/callback"
                ],
            },
            *[
                {
                    "clientId": f"upstream-{name}",
                    "secret": config[f"{name}_secret"],
                    "protocol": "openid-connect",
                    "publicClient": False,
                    "standardFlowEnabled": True,
                    "directAccessGrantsEnabled": False,
                    "redirectUris": [
                        f"https://mcp-{name}.localhost.pomerium.io:{config['pub']}/.pomerium/mcp/client/oauth/callback"
                    ],
                    "protocolMappers": [
                        {
                            "name": f"{name}-audience-mapper",
                            "protocol": "openid-connect",
                            "protocolMapper": "oidc-audience-mapper",
                            "config": {
                                "included.custom.audience": f"https://upstream-{name}.example.test",
                                "id.token.claim": "false",
                                "access.token.claim": "true",
                            },
                        }
                    ],
                }
                for name in ("alpha", "beta")
            ],
        ],
        "users": [
            {
                "username": config["user"],
                "email": "casey@example.test",
                "firstName": "Casey",
                "lastName": "Test",
                "emailVerified": True,
                "enabled": True,
                "realmRoles": ["clearance-alpha"],
                "credentials": [
                    {"type": "password", "temporary": False, "value": config["pw"]}
                ],
            },
            {
                "username": config["viewer2"],
                "email": "morgan@example.test",
                "firstName": "Morgan",
                "lastName": "Viewer",
                "emailVerified": True,
                "enabled": True,
                "credentials": [
                    {"type": "password", "temporary": False, "value": config["pw"]}
                ],
            },
            {
                "username": config["large_user"],
                "email": "largeclaims@example.test",
                "firstName": "Large",
                "lastName": "Claims",
                "emailVerified": True,
                "enabled": True,
                "groups": ["/" + g for g in large_groups],
                "credentials": [
                    {"type": "password", "temporary": False, "value": config["pw"]}
                ],
            },
        ],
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


events = []


def log(*a):
    events.append(" ".join(map(str, [time.time(), *a])))
    if a[0] == "backchannel":
        print("Keycloak backchannel logout", a[1], flush=True)


shared, cookie_secret = H.random_b64_key(), H.random_b64_key()
seq = 0
lock = threading.Lock()
overlap_cond = threading.Condition(lock)
inflight_browser_replicas = []
inflight_mcp_token_replicas = []
kc_refresh_held = False


def mode():
    with lock:
        if Path("fault").exists():
            x = Path("fault").read_text().strip()
            Path("fault").unlink()
            return x
    return ""


Server = H.QuietThreadingHTTPServer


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
        global seq, kc_refresh_held
        path = urllib.parse.urlsplit(self.path).path
        p = self.server.server_port
        if p == config["cb"]:
            return self.reply(200, b"callback-ok", [("Content-Type", "text/plain")])
        if p in (config["alpha"], config["beta"]):
            uname = "alpha" if p == config["alpha"] else "beta"
            expected_aud = f"https://upstream-{uname}.example.test"
            expected_azp = f"upstream-{uname}"
            authz = self.headers.get("Authorization", "")
            if not authz.startswith("Bearer "):
                return self.reply(
                    401,
                    json.dumps({"error": "missing bearer token", "upstream": uname}).encode(),
                    [("Content-Type", "application/json")],
                )
            tok = authz.removeprefix("Bearer ").strip()
            try:
                claims = json.loads(
                    base64.urlsafe_b64decode(tok.split(".")[1] + "==")
                )
            except Exception as e:
                return self.reply(
                    401,
                    json.dumps({"error": f"unparseable jwt: {e}", "upstream": uname}).encode(),
                    [("Content-Type", "application/json")],
                )
            raw_aud = claims.get("aud", [])
            aud_list = [raw_aud] if isinstance(raw_aud, str) else list(raw_aud or [])
            azp = claims.get("azp", "")
            expected_iss = f"http://127.0.0.1:{config['proxy']}/realms/pomerium-e2e"
            now_ts = time.time()
            exp_ts = claims.get("exp", 0)
            err_msg = None
            if claims.get("iss") != expected_iss:
                err_msg = "issuer mismatch"
            elif exp_ts <= now_ts:
                err_msg = f"token expired (exp={exp_ts}, now={now_ts:.3f}, past_by={now_ts - exp_ts:.3f}s)"
            elif expected_aud not in aud_list:
                err_msg = "audience mismatch"
            elif azp != expected_azp:
                err_msg = "azp mismatch"
            if err_msg is not None:
                return self.reply(
                    403,
                    json.dumps(
                        {
                            "error": err_msg,
                            "upstream": uname,
                            "expected_iss": expected_iss,
                            "got_iss": claims.get("iss", ""),
                            "exp": exp_ts,
                            "expected_aud": expected_aud,
                            "got_aud": aud_list,
                            "expected_azp": expected_azp,
                            "got_azp": azp,
                        }
                    ).encode(),
                    [("Content-Type", "application/json")],
                )
            return self.reply(
                200,
                json.dumps(
                    {
                        "upstream": uname,
                        "sub": claims.get("sub", ""),
                        "user": claims.get("preferred_username", ""),
                        "email": claims.get("email", ""),
                        "aud": aud_list,
                        "azp": azp,
                        "exp": exp_ts,
                        "token_digest": digest(tok),
                    }
                ).encode(),
                [("Content-Type", "application/json")],
            )
        if p == config["app"]:
            with lock:
                upstream_hits.append((time.time(), self.path))
            jwt_hdr = self.headers.get("X-Pomerium-Jwt-Assertion", "")
            if not jwt_hdr:
                return self.reply(502, b"no pomerium jwt assertion")
            jwt_hdrs = []
            try:
                jp = json.loads(base64.urlsafe_b64decode(jwt_hdr.split(".")[1] + "=="))
                if "exp" in jp:
                    jwt_hdrs.append(("X-Assertion-Exp", str(int(jp["exp"]))))
                if "iat" in jp:
                    jwt_hdrs.append(("X-Assertion-Iat", str(int(jp["iat"]))))
            except Exception:
                pass
            if self.headers.get("Host", "").startswith("idonly."):
                return self.reply(200, b"idonly-ok", [("Content-Type", "text/plain")] + jwt_hdrs)
            if self.headers.get("Host", "").startswith("userinfo."):
                return self.reply(200, b"userinfo-ok", [("Content-Type", "text/plain")] + jwt_hdrs)
            access = self.headers.get("X-Review-Token", "")
            if not access:
                return self.reply(502, b"no authenticated headers")
            try:
                claims = json.loads(
                    base64.urlsafe_b64decode(access.split(".")[1] + "==")
                )
                assert (
                    claims["iss"]
                    == f"http://127.0.0.1:{config['proxy']}/realms/pomerium-e2e"
                    and claims["exp"] > time.time()
                    and claims["preferred_username"]
                    in (config["user"], config["viewer2"], config["large_user"])
                )
            except (ValueError, AssertionError, KeyError, IndexError, TypeError):
                return self.reply(502, b"invalid token")
            return self.reply(
                200,
                ("upstream " + digest(access)).encode(),
                [("Content-Type", "text/plain")],
            )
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
        if p == config["proxy"] and path == "/.pomerium/backchannel_logout":
            target = config["repls"][0][0]
            h["Host"] = f"authenticate.localhost.pomerium.io:{P}"
            h["X-Forwarded-Proto"] = "https"
        elif p == config["proxy"]:
            target = config["kc"]
            kc_client = data.get("client_id", [""])[0]
            if not kc_client and self.headers.get("Authorization", "").startswith("Basic "):
                try:
                    raw_b = base64.b64decode(self.headers["Authorization"].split(" ", 1)[1]).decode()
                    kc_client = urllib.parse.unquote(raw_b.split(":", 1)[0])
                except Exception:
                    pass
            if attempt:
                fault = mode()
                log(
                    "refresh-request",
                    digest(data["refresh_token"][0]),
                    fault or "normal",
                    "basic" if self.headers.get("Authorization") else "form",
                    "client",
                    kc_client or "-",
                )
        else:
            with lock:
                if REPLICA_COUNT == 1:
                    replica = 0
                else:
                    replica = pinned if pinned is not None else seq % REPLICA_COUNT
                    seq += 1
            target = config["repls"][replica][0]
            h["X-Forwarded-Proto"] = "https"
        is_browser_app = False
        is_mcp_token = False
        if p == P:
            host_hdr = self.headers.get("Host", "")
            is_browser_app = host_hdr.startswith("app.") and path == "/private"
            is_mcp_token = host_hdr.startswith("mcp.") and path == "/.pomerium/mcp/token"

        forwarded_tracked = False
        conn = http.client.HTTPConnection("127.0.0.1", target, timeout=25)
        try:
            conn.request(self.command, self.path, body=body or None, headers=h)
            # Mark as forwarded ONLY after conn.request() writes the request to Envoy.
            if is_browser_app or is_mcp_token:
                with lock:
                    if is_browser_app:
                        inflight_browser_replicas.append(replica + 1)
                    if is_mcp_token:
                        inflight_mcp_token_replicas.append(replica + 1)
                    forwarded_tracked = True
                    overlap_cond.notify_all()
            res = conn.getresponse()
            code = res.status
            headers = res.getheaders()
            out = res.read()
        except (OSError, http.client.HTTPException) as e:
            log("dial", replica, type(e).__name__)
            return self.reply(502, b"upstream unavailable")
        finally:
            conn.close()
            if forwarded_tracked:
                with lock:
                    if is_browser_app:
                        inflight_browser_replicas.remove(replica + 1)
                    if is_mcp_token:
                        inflight_mcp_token_replicas.remove(replica + 1)
                    overlap_cond.notify_all()
        if p == config["proxy"]:
            if path == "/.pomerium/backchannel_logout":
                log("backchannel", code)
            if form:
                tokens = json.loads(out)
                kc_client = data.get("client_id", [""])[0]
                if not kc_client and self.headers.get("Authorization", "").startswith("Basic "):
                    try:
                        raw_b = base64.b64decode(self.headers["Authorization"].split(" ", 1)[1]).decode()
                        kc_client = urllib.parse.unquote(raw_b.split(":", 1)[0])
                    except Exception:
                        pass
                tok_user = "-"
                has_ui_claim_at = False
                has_ui_claim_id = False
                if tokens.get("access_token"):
                    try:
                        c_tok = json.loads(base64.urlsafe_b64decode(tokens["access_token"].split(".")[1] + "=="))
                        tok_user = c_tok.get("preferred_username", "-")
                        has_ui_claim_at = "userinfo_clearance" in c_tok
                    except Exception:
                        pass
                if tokens.get("id_token"):
                    try:
                        id_tok = json.loads(base64.urlsafe_b64decode(tokens["id_token"].split(".")[1] + "=="))
                        has_ui_claim_id = "userinfo_clearance" in id_tok
                    except Exception:
                        pass
                log(
                    "keycloak",
                    form,
                    code,
                    "access",
                    digest(tokens.get("access_token", "")),
                    "refresh",
                    digest(tokens.get("refresh_token", "")),
                    "expires_in",
                    tokens.get("expires_in"),
                    tokens.get("error", ""),
                    "client",
                    kc_client or "-",
                    "user",
                    tok_user,
                    f"ui_in_at={has_ui_claim_at}",
                    f"ui_in_id={has_ui_claim_id}",
                )
            if path.endswith("/userinfo"):
                has_ui_claim = False
                if code == 200:
                    try:
                        ui_body = json.loads(out)
                        has_ui_claim = "clearance-alpha" in (ui_body.get("userinfo_clearance") or [])
                    except Exception:
                        pass
                log("userinfo", code, f"has_clearance={has_ui_claim}")
                if code == 200 and Path("userinfo-hold").exists():
                    Path("userinfo-held").write_text(f"has_clearance={has_ui_claim}")
                    for _ in range(200):
                        if not Path("userinfo-hold").exists():
                            break
                        time.sleep(0.05)
            if attempt and code == 200:
                if fault == "bad-id":
                    tokens["id_token"] = "malformed"
                    return self.reply(
                        200,
                        json.dumps(tokens).encode(),
                        [("Content-Type", "application/json")],
                    )
                if fault == "timeout":
                    # Hold past Core's 30s provider timeout (AttemptTTL) so
                    # Core's real deadline fires OutcomeUnknown -> GrantUncertain.
                    self.close_connection = True
                    time.sleep(32)
                    return
                if fault == "503":
                    return self.reply(
                        503,
                        b'{"error":"temporarily_unavailable"}',
                        [("Content-Type", "application/json")],
                    )
                if fault == "drop":
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                if fault == "hold":
                    Path("consumed").write_text("yes")
                    with lock:
                        kc_refresh_held = True
                        overlap_cond.notify_all()
                    try:
                        for _ in range(200):
                            if not Path("consumed").exists():
                                break
                            time.sleep(0.05)
                    finally:
                        with lock:
                            kc_refresh_held = False
                            overlap_cond.notify_all()
        else:
            log("edge", replica, self.command, path, code)
            for k, val in headers:
                if (
                    k.lower() == "set-cookie"
                    and val.startswith("_pomerium=")
                    and val.split(";")[0] != "_pomerium="
                ) and self.headers.get("Host", "").startswith(("app.", "idonly.", "userinfo.")):
                    Path("latest.cookie").write_text(val.split(";")[0])
                    Path("latest.setcookie").write_text(val)
            headers = list(headers) + [("X-LB-Replica", str(replica + 1))]
        self.reply(code, out, headers)


servers = []
proxy_server = None
last_grant_write = {}
limits = []
bucket_ops = []
rate_port = port() if topology == "ha" else 0


def _on_session_commit():
    if Path("kill-on-commit").exists():
        Path("kill-on-commit").unlink()
        stop(0, kill=True)
        Path("committed").touch()
        return True
    return False


def listen():
    if topology == "ha":
        gcs_handler = H.make_gcs_proxy_handler(
            config["gs"],
            bucket_requests,
            session_commits,
            last_grant_write,
            limits,
            use_wall_time=False,
            on_session_commit=_on_session_commit,
            enforce_all_keys=True,
            bucket_ops=bucket_ops,
        )
        upstream = Server(("127.0.0.1", rate_port), gcs_handler)
        servers.append(upstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
    global proxy_server
    for p in [config["proxy"], config["app"], config["alpha"], config["beta"], config["cb"], P]:
        bind_host = "0.0.0.0" if p == config["proxy"] else "127.0.0.1"
        s = Server((bind_host, p), Handler)
        if p == P:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain("cert.pem", "key.pem")
            s.socket = tls.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
        if p == config["proxy"]:
            proxy_server = s


def pause_kc_proxy():
    global proxy_server
    if proxy_server is not None:
        proxy_server.shutdown()
        proxy_server.server_close()
        if proxy_server in servers:
            servers.remove(proxy_server)
        proxy_server = None


def resume_kc_proxy():
    global proxy_server
    if proxy_server is None:
        s = Server(("0.0.0.0", config["proxy"]), Handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        servers.append(s)
        proxy_server = s


processes = {}


def inspect_sock_path(n):
    return H.inspect_sock_path(config["prefix"], n)


def standalone_db_path():
    return B / "standalone-state.db"


def state_dsn():
    if topology == "standalone":
        return f"file://{standalone_db_path()}"
    return f"gs://{config['bucket']}?access_id=-"


def summarize_wire(bmark, req_mark=0):
    ops = bucket_ops[bmark:]
    raw_reqs = bucket_requests[req_mark:]
    req = {"reads": 0, "writes": 0, "lists": 0, "deletes": 0, "by_prefix": {}}
    bg_crl_reads = 0
    for idx, op in enumerate(ops):
        obj = op["obj"]
        pref = op["prefix"]
        raw_path = raw_reqs[idx][1] if idx < len(raw_reqs) else ""
        hay = " ".join((obj, pref, raw_path))
        if "revocations" in hay:
            if op["method"] in ("GET", "HEAD") and not op["is_list"]:
                bg_crl_reads += 1
            continue
        bucket_kind = "other"
        for cand in ("grants", "attempts", "sessions", "mcp", "idle"):
            if f"/{cand}/" in hay or obj.startswith(f"e2e/{cand}/"):
                bucket_kind = cand
                break
        req["by_prefix"][bucket_kind] = req["by_prefix"].get(bucket_kind, 0) + 1
        if op["is_list"]:
            req["lists"] += 1
        elif op["method"] in ("GET", "HEAD"):
            req["reads"] += 1
        elif op["method"] == "DELETE":
            req["deletes"] += 1
        elif op["method"] in ("POST", "PUT"):
            req["writes"] += 1
    return req, bg_crl_reads


def start(n, cookie_expire="8h", strict_idle_timeout=None, use_default_staleness=False):
    a, g, h = config["repls"][n]
    prefix_line = "state_storage_prefix: e2e\n" if topology == "ha" else ""
    idle_line = f"state_strict_idle_timeout: {strict_idle_timeout}\n" if strict_idle_timeout else ""
    staleness_lines = "" if use_default_staleness else "state_revocation_sync_interval: 500ms\nstate_revocation_max_staleness: 4s\n"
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
pass_identity_headers: true
databroker_storage_type: none
state_storage_dsn: "{state_dsn()}"
{prefix_line}{idle_line}{staleness_lines}inspect_socket_path: {inspect_sock_path(n)}
runtime_flags:
  product_analytics: false
  mcp: true
  mcp_dynamic_client_registration: true
routes:
  - from: https://app.localhost.pomerium.io:{P}
    to: http://127.0.0.1:{config["app"]}
    set_request_headers:
      X-Review-Token: "$pomerium.access_token"
    policy:
      - allow:
          and:
            - authenticated_user: true
  - from: https://idonly.localhost.pomerium.io:{P}
    to: http://127.0.0.1:{config["app"]}
    preserve_host_header: true
    pass_identity_headers: true
    policy:
      - allow:
          and:
            - authenticated_user: true
  - from: https://userinfo.localhost.pomerium.io:{P}
    to: http://127.0.0.1:{config["app"]}
    preserve_host_header: true
    pass_identity_headers: true
    policy:
      - allow:
          and:
            - claim/userinfo_clearance: clearance-alpha
  - from: https://mcp.localhost.pomerium.io:{P}
    to: http://127.0.0.1:{config["app"]}
    mcp:
      server: {{}}
    set_request_headers:
      X-Review-Token: "$pomerium.access_token"
    policy:
      - allow:
          and:
            - authenticated_user: true
  - from: https://mcp-alpha.localhost.pomerium.io:{P}
    to: http://127.0.0.1:{config["alpha"]}
    mcp:
      server:
        upstream_oauth2:
          client_id: upstream-alpha
          client_secret: {config["alpha_secret"]}
          scopes: [openid, profile, email]
          endpoint:
            auth_url: http://127.0.0.1:{config["proxy"]}/realms/pomerium-e2e/protocol/openid-connect/auth
            token_url: http://127.0.0.1:{config["proxy"]}/realms/pomerium-e2e/protocol/openid-connect/token
    policy:
      - allow:
          and:
            - authenticated_user: true
  - from: https://mcp-beta.localhost.pomerium.io:{P}
    to: http://127.0.0.1:{config["beta"]}
    mcp:
      server:
        upstream_oauth2:
          client_id: upstream-beta
          client_secret: {config["beta_secret"]}
          scopes: [openid, profile, email]
          endpoint:
            auth_url: http://127.0.0.1:{config["proxy"]}/realms/pomerium-e2e/protocol/openid-connect/auth
            token_url: http://127.0.0.1:{config["proxy"]}/realms/pomerium-e2e/protocol/openid-connect/token
    policy:
      - allow:
          and:
            - authenticated_user: true
"""
    H.start_replica(B, config["prefix"], config["repls"], rate_port, processes, n, conf)


def stop(n, kill=False):
    H.stop_replica(processes, config["repls"], n, kill=kill)


def browser(*args):
    return H.browser_cmd(config["prefix"], *args, timeout=60)


def chrome_fetch_private(tag, count_n=3):
    """Fire parallel same-origin fetches from the signed-in Chrome tab using its browser cookie jar."""
    script = Path(f"chrome_fetch_{tag}.js")
    script.write_text(
        f"""async (page) => {{
  const res = await page.evaluate(async () => {{
    return await Promise.all(Array.from({{length: {count_n}}}, (_, i) =>
      fetch(`/private?tag={tag}&i=${{i}}`, {{
        credentials: "same-origin",
        redirect: "manual",
      }}).then(async (r) => ({{
        status: r.status,
        replica: Number(r.headers.get("x-lb-replica") || "0"),
        body: (await r.text()).trim(),
      }}))
    ));
  }});
  return JSON.stringify(res);
}}"""
    )
    out = browser("run-code", "--filename", str(script))
    m = re.search(r"### Result\s*\n(.*)", out, re.S)
    if not m:
        raise RuntimeError(f"Could not parse playwright-cli result for {tag}:\n{out}")
    val = json.loads(m.group(1).strip())
    if isinstance(val, str):
        val = json.loads(val)
    return [(int(x["status"]), int(x["replica"]), x["body"]) for x in val]


def write_login_js(username, host_prefix="app"):
    Path("login.js").write_text(
        f"""async (page) => {{
 await page.context().clearCookies()
 await page.goto("https://{host_prefix}.localhost.pomerium.io:{P}/private")
 await page.getByRole("textbox",{{name:"Username or email"}}).fill({json.dumps(username)})
 await page.getByRole("textbox",{{name:"Password"}}).fill({json.dumps(config["pw"])})
 await page.getByRole("button",{{name:"Sign In"}}).click()
 await page.waitForURL("https://{host_prefix}.localhost.pomerium.io:{P}/private",{{timeout:15000}})
 const text = await page.locator("body").innerText()
 if(!text.startsWith("upstream ") && !text.startsWith("idonly-ok") && !text.startsWith("userinfo-ok"))throw Error("app not reached: " + text)
 return text
}}"""
    )


def open_browser():
    H.open_chrome(config["prefix"])


PUBLIC_TLS_CTX = ssl._create_unverified_context()


def public_req(host_prefix, method, path, body=None, extra_headers=None):
    """Send a real HTTPS request through the non-sticky public TLS load balancer."""
    conn = http.client.HTTPSConnection("127.0.0.1", P, timeout=20, context=PUBLIC_TLS_CTX)
    headers = {
        "Host": f"{host_prefix}.localhost.pomerium.io:{P}",
        "Connection": "close",
    }
    if extra_headers:
        headers.update(extra_headers)
    try:
        conn.request(method, path, body=body, headers=headers)
        res = conn.getresponse()
        data = res.read()
        hdrs = dict((k.lower(), v) for k, v in res.getheaders())
        rep_id = int(hdrs.get("x-lb-replica", "0"))
        return res.status, rep_id, hdrs, data.decode(errors="ignore")
    finally:
        conn.close()


def hit_raw(n, host_prefix="app", timeout=10, path="/private"):
    conn = http.client.HTTPConnection(
        "127.0.0.1", config["repls"][n % REPLICA_COUNT][0], timeout=timeout
    )
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Host": f"{host_prefix}.localhost.pomerium.io:{config['pub']}",
                "X-Forwarded-Proto": "https",
                "Cookie": cookie,
            },
        )
        res = conn.getresponse()
        body = res.read()
        set_cookies = [v for k, v in res.getheaders() if k.lower() == "set-cookie"]
        return res.status, body.decode(errors="ignore")[:40], set_cookies
    except (OSError, http.client.HTTPException) as e:
        return -1, type(e).__name__, []
    finally:
        conn.close()


def hit(n, host_prefix="app", timeout=10, path="/private"):
    status, body, set_cookies = hit_raw(n, host_prefix, timeout=timeout, path=path)
    if status == 503 and set_cookies:
        return (-2, "changed cookie during outage")
    return (
        status,
        body if body.startswith(("upstream ", "idonly-ok", "userinfo-ok")) else "-",
    )


def burst(total, host_prefix="app", timeout=10, replicas=None):
    targets = replicas if replicas is not None else list(range(REPLICA_COUNT))
    with concurrent.futures.ThreadPoolExecutor(max_workers=total) as pool:
        return collections.Counter(
            pool.map(lambda i: hit(targets[i % len(targets)], host_prefix, timeout=timeout), range(total))
        )


def _rotl32(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _hchacha20(key, nonce16):
    s = list(struct.unpack("<4I8I4I", b"expand 32-byte k" + key + nonce16))
    for _ in range(10):
        for a, b, c, d in (
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ):
            s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 16)
            s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 12)
            s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 8)
            s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 7)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def _open_scv1(context_aad, ct):
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    key_bytes = base64.b64decode(shared)
    assert ct[:4] == b"SCV1", f"unexpected envelope header {ct[:4]!r}"
    kid_len = ct[4]
    kid = ct[5 : 5 + kid_len]
    off = 5 + kid_len
    nonce24 = ct[off : off + 24]
    body = ct[off + 24 :]
    aad = context_aad.encode() + b"\x00" + kid
    subkey = _hchacha20(key_bytes, nonce24[:16])
    nonce12 = b"\x00\x00\x00\x00" + nonce24[16:24]
    return ChaCha20Poly1305(subkey).decrypt(nonce12, body, aad)


def read_grant_records():
    """Read and decrypt all grants/*.enc records from the active state store."""
    out = {}
    if topology == "standalone":
        con = sqlite3.connect(f"file:{standalone_db_path()}?mode=ro", uri=True, timeout=5.0)
        try:
            rows = con.execute("SELECT key, data FROM state_objects WHERE key LIKE 'grants/%'").fetchall()
        finally:
            con.close()
        for key, raw in rows:
            out[key] = json.loads(_open_scv1(key, bytes(raw)))
        return out
    base = endpoint(config["gs"]) + "/storage/v1/b/" + config["bucket"] + "/o"
    with urllib.request.urlopen(base + "?prefix=e2e/grants/", timeout=6) as response:
        items = json.load(response).get("items", [])
    for item in items:
        full_name = item["name"]
        logical_key = full_name.removeprefix("e2e/")
        media_url = base + "/" + urllib.parse.quote(full_name, safe="") + "?alt=media"
        with urllib.request.urlopen(media_url, timeout=6) as resp:
            raw = resp.read()
        out[logical_key] = json.loads(_open_scv1(logical_key, raw))
    return out


def count(start_idx, tag):
    return [line for line in events[start_idx:] if tag in line]


def store_object_counts():
    """Return object counts by prefix (attempts, grants, sessions, revocations)."""
    if topology == "standalone":
        con = sqlite3.connect(f"file:{standalone_db_path()}?mode=ro", uri=True, timeout=5.0)
        try:
            rows = con.execute("SELECT key FROM state_objects").fetchall()
        finally:
            con.close()
        return collections.Counter(k.split("/")[0] for (k,) in rows)
    query = (
        endpoint(config["gs"]) + "/storage/v1/b/" + config["bucket"] + "/o?prefix=e2e/"
    )
    with urllib.request.urlopen(query, timeout=6) as response:
        return collections.Counter(
            o["name"].split("/")[1] for o in json.load(response).get("items", [])
        )


def wait_for_exchange(marker, timeout=10.0):
    """Wait (bounded) for a due background refresh POST + Keycloak 200 to land."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        accept = count(marker, "keycloak refresh_token 200")
        if accept:
            return count(marker, "refresh-request"), accept
        time.sleep(0.05)
    return count(marker, "refresh-request"), count(marker, "keycloak refresh_token 200")


def wait_for_upstream_token(expected_token, timeout=10.0):
    """Wait (bounded) until every replica serves the rotated access token."""
    want = (200, "upstream " + expected_token)
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = [hit(i) for i in range(REPLICA_COUNT)]
        if all(r == want for r in last):
            return last
        time.sleep(0.1)
    raise AssertionError(
        f"replicas did not converge to rotated token {expected_token!r} within {timeout}s: {last}"
    )


def restart(i):
    stop(i)
    start(i)


def check_partition(expected_upstream):
    global recovery_rotations
    marker = len(events)
    name = config["prefix"] + "-gcs"

    def ready(with_bodies=False):
        statuses = []
        bodies = []
        for _, _, hp in config["repls"]:
            con = http.client.HTTPConnection("127.0.0.1", hp, timeout=2)
            con.request("GET", "/readyz")
            res = con.getresponse()
            statuses.append(res.status)
            bodies.append(res.read().decode(errors="ignore"))
            con.close()
        return (statuses, bodies) if with_bodies else statuses

    pre_ready, pre_bodies = ready(with_bodies=True)
    pre_burst = burst(9)
    print("healthy", pre_ready, dict(pre_burst), flush=True)
    if pre_ready != [200] * 3:
        for idx, (st, bd) in enumerate(zip(pre_ready, pre_bodies)):
            if st != 200:
                print(f"PRE-PAUSE /readyz pod {idx} status={st} body={bd}", flush=True)
    assert pre_ready == [200] * 3, f"expected all 3 replicas ready before partition pause, got {pre_ready}"
    assert pre_burst == {(200, "upstream " + expected_upstream): 9}, (
        f"expected 9 upstream successes before partition pause, got {dict(pre_burst)}"
    )
    pids_before = [processes[i].pid for i in range(3)]
    subprocess.run(["docker", "pause", name], check=True)
    try:
        time.sleep(5.25)
        conditions = ready()
        results = burst(9)
        print("stale", conditions, dict(results), flush=True)
        outage_refreshes = count(marker, "refresh-request")
    finally:
        subprocess.run(["docker", "unpause", name], check=True)
        unpaused_at = time.monotonic()
    assert conditions == [503] * 3 and results == {(503, "-"): 9}, (
        "stale replicas accepted traffic or mutated cookie"
    )
    assert not outage_refreshes, f"unexpected token refresh during outage: {outage_refreshes}"

    # S1: a transport outage must clear automatically after the next complete
    # revocation poll, using the same cookies and the same three live processes
    # with no restart.
    expected_result = {(200, "upstream " + expected_upstream): 9}
    deadline = unpaused_at + 30.0
    rec_ready = []
    rec_burst = {}
    recovered_s = None
    while time.monotonic() < deadline:
        rec_ready = ready()
        if rec_ready == [200] * 3:
            rec_burst = dict(burst(9))
            if rec_burst == expected_result:
                recovered_s = time.monotonic() - unpaused_at
                break
        time.sleep(0.25)
    assert recovered_s is not None, (
        f"replicas did not recover automatically within 30s after unpause (no restart): "
        f"ready={rec_ready} burst={rec_burst} expected={expected_result}"
    )
    pids_after = [processes[i].pid for i in range(3)]
    assert pids_after == pids_before, (
        f"replicas must stay the same live processes without restart: before={pids_before} after={pids_after}"
    )
    recovery_rotations = len(count(marker, "refresh-request"))
    print(
        f"automatic recovery verified without restart in {recovered_s:.2f}s "
        f"(pids={pids_after}); ready={rec_ready} burst={rec_burst}; "
        f"rotation calls during recovery={recovery_rotations}",
        flush=True,
    )
    assert recovery_rotations == len(count(marker, "keycloak refresh_token 200")) <= 1


pinned = None
bucket_requests = []
session_commits = []
upstream_hits = []


def kc_admin_remove_realm_role(username, role_name):
    """Remove a realm role from a user via Keycloak's real Admin REST API."""
    base = endpoint(config["kc"])
    tok_req = urllib.request.Request(
        base + "/realms/master/protocol/openid-connect/token",
        data=urllib.parse.urlencode(
            {
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": "admin",
            }
        ).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(tok_req, timeout=10) as resp:
        admin_tok = json.load(resp)["access_token"]
    hdrs = {"Authorization": "Bearer " + admin_tok, "Content-Type": "application/json"}
    u_req = urllib.request.Request(
        base + "/admin/realms/pomerium-e2e/users?" + urllib.parse.urlencode({"username": username, "exact": "true"}),
        headers=hdrs,
    )
    with urllib.request.urlopen(u_req, timeout=10) as resp:
        users = json.load(resp)
    assert len(users) == 1, f"expected 1 user {username}, got {len(users)}"
    uid = users[0]["id"]
    r_req = urllib.request.Request(
        base + f"/admin/realms/pomerium-e2e/roles/{urllib.parse.quote(role_name)}",
        headers=hdrs,
    )
    with urllib.request.urlopen(r_req, timeout=10) as resp:
        role_obj = json.load(resp)
    del_req = urllib.request.Request(
        base + f"/admin/realms/pomerium-e2e/users/{uid}/role-mappings/realm",
        data=json.dumps([{"id": role_obj["id"], "name": role_obj["name"]}]).encode(),
        headers=hdrs,
        method="DELETE",
    )
    with urllib.request.urlopen(del_req, timeout=10) as resp:
        assert resp.status in (200, 204), resp.status
    verify_req = urllib.request.Request(
        base + f"/admin/realms/pomerium-e2e/users/{uid}/role-mappings/realm",
        headers=hdrs,
    )
    with urllib.request.urlopen(verify_req, timeout=10) as resp:
        rem = [r["name"] for r in json.load(resp)]
    assert role_name not in rem, rem


def kc_admin_set_user_enabled(username, enabled):
    """Enable or disable a user via Keycloak's real Admin REST API."""
    base = endpoint(config["kc"])
    tok_req = urllib.request.Request(
        base + "/realms/master/protocol/openid-connect/token",
        data=urllib.parse.urlencode(
            {
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": "admin",
            }
        ).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(tok_req, timeout=10) as resp:
        admin_tok = json.load(resp)["access_token"]
    hdrs = {"Authorization": "Bearer " + admin_tok, "Content-Type": "application/json"}
    u_req = urllib.request.Request(
        base + "/admin/realms/pomerium-e2e/users?" + urllib.parse.urlencode({"username": username, "exact": "true"}),
        headers=hdrs,
    )
    with urllib.request.urlopen(u_req, timeout=10) as resp:
        users = json.load(resp)
    assert len(users) == 1, f"expected 1 user {username}, got {len(users)}"
    uid = users[0]["id"]
    upd_req = urllib.request.Request(
        base + f"/admin/realms/pomerium-e2e/users/{uid}",
        data=json.dumps({"enabled": bool(enabled)}).encode(),
        headers=hdrs,
        method="PUT",
    )
    with urllib.request.urlopen(upd_req, timeout=10) as resp:
        assert resp.status in (200, 204), resp.status


def kc_admin_set_realm_at_lifespan(seconds):
    """Set accessTokenLifespan on the pomerium-e2e realm via Keycloak Admin API."""
    base = endpoint(config["kc"])
    tok_req = urllib.request.Request(
        base + "/realms/master/protocol/openid-connect/token",
        data=urllib.parse.urlencode(
            {
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": "admin",
            }
        ).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(tok_req, timeout=10) as resp:
        admin_tok = json.load(resp)["access_token"]
    hdrs = {"Authorization": "Bearer " + admin_tok, "Content-Type": "application/json"}
    upd_req = urllib.request.Request(
        base + "/admin/realms/pomerium-e2e",
        data=json.dumps({"accessTokenLifespan": int(seconds)}).encode(),
        headers=hdrs,
        method="PUT",
    )
    with urllib.request.urlopen(upd_req, timeout=10) as resp:
        assert resp.status in (200, 204), resp.status


def perform(scenario):
    global cookie, pinned
    if scenario == "signout-30s-default":
        # Prove the accepted 30-second HA warm-cache sign-out bound at REAL
        # default settings (state_revocation_sync_interval and
        # state_revocation_max_staleness omitted -> built-in 5s / 30s defaults).
        # Under steady traffic on every warm replica:
        #   - Sign-out replica (replica 3) denies immediately (0 post-sign-out allows).
        #   - Warm peer replicas (replicas 1 and 2) serve warm 200s with 0
        #     request-driven bucket reads while under their 30s trust window.
        #   - Steady allowed requests NEVER extend the 30s limit: every warm
        #     replica denies at <= 30.0s after sign-out (and <= 30.0s from its
        #     own warm fetch) and stays denied afterward.
        assert topology == "ha", "signout-30s-default requires topology=ha"
        pinned = None
        for i in range(REPLICA_COUNT):
            stop(i)
        for i in range(REPLICA_COUNT):
            start(i, cookie_expire="8h", use_default_staleness=True)
        kc_admin_set_realm_at_lifespan(90)
        try:
            open_browser()
            write_login_js(config["user"], "app")
            auth_start = len(events)
            Path("latest.cookie").unlink(missing_ok=True)
            body = browser("run-code", "--filename", "login.js")
            assert "upstream " in body, body
            cookie = Path("latest.cookie").read_text().strip()
            auth = count(auth_start, "keycloak authorization_code 200")
            assert len(auth) == 1, auth
            initial = auth[0].split()[5]

            # Warm ALL 3 replicas so each holds the session in local SQLite.
            warm_ts = {}
            for r in range(REPLICA_COUNT):
                res = hit(r)
                assert res == (200, "upstream " + initial), (r, res)
                warm_ts[r] = time.monotonic()

            # Wait 2.0s before sign-out so we can also confirm the 30s clock is
            # anchored to warm fetch (not extended by steady traffic).
            time.sleep(2.0)

            # Sign out on replica 3 (index 2).
            before_logout = len(session_commits)
            pinned = 2
            browser(
                "run-code",
                f'async page=>{{await page.goto("https://app.localhost.pomerium.io:{P}/.pomerium/sign_out")}}',
            )
            pinned = None
            assert len(session_commits) > before_logout, "sign-out did not commit session tombstone"
            signout_ts = session_commits[-1]

            # Replica 3 (the replica that handled sign-out) must deny immediately.
            r3_imm = hit_raw(2)
            assert r3_imm[0] in (302, 401), f"sign-out replica 3 allowed after sign-out: {r3_imm}"

            # Drive steady traffic to warm peers (replicas 1 & 2, indices 0 & 1)
            # every 0.4s until both deny, recording per-replica counts and times.
            bmark_steady = len(bucket_ops)
            steady_req_mark = len(bucket_requests)
            allowed_count = {0: 0, 1: 0, 2: 0}
            last_allowed_s = {0: None, 1: None, 2: None}
            first_denied_s = {0: None, 1: None, 2: round(time.monotonic() - signout_ts, 3)}
            cleared_cookie = {0: False, 1: False, 2: any("_pomerium=;" in sc or "Max-Age=0" in sc or "expires=Thu, 01 Jan 1970" in sc for sc in r3_imm[2])}
            warm_bucket_reads_before_first_deny = None

            deadline = signout_ts + 35.0
            while time.monotonic() < deadline:
                for r in (0, 1):
                    now_s = round(time.monotonic() - signout_ts, 3)
                    st, bdy, scs = hit_raw(r)
                    if st == 200:
                        assert bdy == "upstream " + initial, (r, st, bdy)
                        allowed_count[r] += 1
                        last_allowed_s[r] = now_s
                        assert now_s <= 30.0, (
                            f"warm replica {r+1} allowed request past 30s default limit: +{now_s}s after sign-out"
                        )
                    else:
                        assert st in (302, 401), (r, st, bdy)
                        if first_denied_s[r] is None:
                            first_denied_s[r] = now_s
                            if warm_bucket_reads_before_first_deny is None:
                                # Count request-driven session reads during the warm window before first expiry.
                                warm_reads = [
                                    op for op in bucket_ops[bmark_steady:]
                                    if op["method"] in ("GET", "HEAD") and "/sessions/" in op["obj"]
                                ]
                                warm_bucket_reads_before_first_deny = len(warm_reads)
                        if any("_pomerium=;" in sc or "Max-Age=0" in sc or "expires=Thu, 01 Jan 1970" in sc for sc in scs):
                            cleared_cookie[r] = True
                # Also spot-check replica 3 stays denied.
                st3, _, _ = hit_raw(2)
                assert st3 in (302, 401), f"sign-out replica 3 re-allowed: {st3}"
                if first_denied_s[0] is not None and first_denied_s[1] is not None:
                    break
                time.sleep(0.4)

            # Confirm all 3 replicas stay denied for 3 more rounds after expiration.
            for _ in range(3):
                for r in range(REPLICA_COUNT):
                    st, _, _ = hit_raw(r)
                    assert st in (302, 401), f"replica {r+1} re-allowed after denial: {st}"

            # Confirm 0 OAuth refreshes fired during the 30s proof (proves the
            # bound was enforced purely by the 30s local trust TTL, not OAuth).
            ref_during = count(auth_start, "refresh-request")
            print(
                f"signout-30s-default (ha, built-in 5s/30s defaults, 0 shortened staleness):\n"
                f"  signout_replica_3: immediate_deny_status={r3_imm[0]} post_signout_allows=0\n"
                f"  warm_replica_1: steady_allows={allowed_count[0]} last_allowed_after_signout={last_allowed_s[0]}s first_denied={first_denied_s[0]}s cleared_cookie={cleared_cookie[0]}\n"
                f"  warm_replica_2: steady_allows={allowed_count[1]} last_allowed_after_signout={last_allowed_s[1]}s first_denied={first_denied_s[1]}s cleared_cookie={cleared_cookie[1]}\n"
                f"  refresh_POSTs_during_30s={len(ref_during)} (proves pure 30s staleness bound, allowed requests never extended limit)",
                flush=True,
            )
            assert len(ref_during) == 0, f"unexpected refresh during 30s signout proof: {ref_during}"
            for r in (0, 1):
                assert allowed_count[r] >= 20, f"expected steady warm traffic on replica {r+1}, got {allowed_count[r]} allows"
                assert last_allowed_s[r] is not None and last_allowed_s[r] <= 30.0, (r, last_allowed_s[r])
                assert first_denied_s[r] is not None and first_denied_s[r] <= 31.0, (r, first_denied_s[r])
                assert cleared_cookie[r], f"replica {r+1} did not clear cookie on confirmed revocation"
        finally:
            kc_admin_set_realm_at_lifespan(15)
            for i in range(REPLICA_COUNT):
                stop(i)
            for i in range(REPLICA_COUNT):
                start(i)
        return
    if scenario == "refused-idonly":
        # Item 2: A user refused by the IdP must lose access on every route by
        # default (not only token-forwarding routes), measured within access
        # token lifetime in both standalone WAL and non-sticky HA.
        pinned = None
        auth_start = len(events)
        open_browser()
        write_login_js(config["user"], "idonly")
        body = browser("run-code", Path("login.js").read_text())
        assert "idonly-ok" in body, body
        cookie = Path("latest.cookie").read_text().strip()
        auth = count(auth_start, "keycloak authorization_code 200")
        assert len(auth) == 1, auth
        assert [hit(i, "idonly") for i in range(REPLICA_COUNT)] == [
            (200, "idonly-ok")
        ] * REPLICA_COUNT
        try:
            kc_admin_set_user_enabled(config["user"], False)
            t_disabled = time.time()
            marker = len(events)
            denied_at = None
            denied_res = None
            i = 0
            while time.time() - t_disabled <= 20.0:
                res = hit(i % REPLICA_COUNT, "idonly")
                i += 1
                if res[0] in (302, 401):
                    denied_at = time.time()
                    denied_res = res
                    break
                time.sleep(0.35)
            assert denied_at is not None, "disabled user retained idonly. access past 20s"
            bound_sec = round(denied_at - t_disabled, 3)
            # Re-check all replicas (on cold/refused session); note warm other
            # replicas may still serve until MaxStaleness if not refreshed yet,
            # while the refusing replica and any cold replica deny immediately.
            refusals = count(marker, "keycloak refresh_token 400")
            print(
                f"refused-idonly ({topology}): disabled_user denied on idonly. in {bound_sec}s "
                f"(bound <= 16.0s), first_deny={denied_res}, kc_400_refusals={len(refusals)}",
                flush=True,
            )
            assert bound_sec <= 16.0, f"refusal bound too slow: {bound_sec}s"
            assert len(refusals) >= 1, "expected Keycloak 400 refusal on refresh"
            # Verify immediate denial on a freshly restarted/cold replica too.
            if topology == "standalone":
                stop(0, kill=True)
                start(0)
                cold_res = [hit(0, "idonly")]
            else:
                restart(1)
                cold_res = [hit(1, "idonly")]
            assert all(r[0] in (302, 401) for r in cold_res), cold_res
        finally:
            kc_admin_set_user_enabled(config["user"], True)
        return
    if scenario == "userinfo-policy":
        # Prove UserInfo-dependent policy enforcement + competing strict-idle write
        # safety with a real Keycloak claim present ONLY in /userinfo:
        #  1. Enable state_userinfo_refresh_interval=3s alongside strict idle (12s).
        #  2. Sign in with Chrome on userinfo., verify claim absent from id_token and
        # Real UserInfo freshness contract (authorize/userinfo.go constants:
        # 60s refresh age, 120s max age) with competing strict-idle session write:
        #  1. Set Keycloak accessTokenLifespan=75s (restored in finally) so the
        #     60s UserInfo refresh runs before OAuth token expiry, with strict
        #     idle (90s -> 9s write interval).
        #  2. Log in via real Chrome + Keycloak, confirm clearance-alpha is ONLY
        #     in /userinfo (absent from access_token and id_token), verify initial
        #     200 userinfo-ok & idonly-ok on every replica.
        #  3. Remove the UserInfo-only realm role at Keycloak via Admin REST API.
        #  4. Keep browser active via idonly. before 60s and assert ZERO early
        #     /userinfo calls before the real 60s userInfoRefreshAge constant.
        #  5. At >=61s, hold the due /userinfo response while idonly. commits a
        #     competing strict-idle session write for the same session, then release.
        #  6. Assert every replica converges to 403 on userinfo. with cookie intact,
        #     and idonly. keeps returning 200 idonly-ok including past 75s AT expiry
        #     with 0 additional UserInfo calls.
        pinned = None
        kc_admin_set_realm_at_lifespan(90)
        for i in range(REPLICA_COUNT):
            stop(i)
        for i in range(REPLICA_COUNT):
            start(i, cookie_expire="8h", strict_idle_timeout="20s")

        def hit_with_assertion(n, host_prefix):
            conn = http.client.HTTPConnection(
                "127.0.0.1", config["repls"][n % REPLICA_COUNT][0], timeout=12
            )
            try:
                conn.request(
                    "GET",
                    "/private",
                    headers={
                        "Host": f"{host_prefix}.localhost.pomerium.io:{config['pub']}",
                        "X-Forwarded-Proto": "https",
                        "Cookie": cookie,
                    },
                )
                res = conn.getresponse()
                body = res.read().decode(errors="ignore")[:40]
                exp = int(res.getheader("X-Assertion-Exp") or "0")
                iat = int(res.getheader("X-Assertion-Iat") or "0")
                set_cookies = [v for k, v in res.getheaders() if k.lower() == "set-cookie"]
                return res.status, body, exp, iat, set_cookies
            finally:
                conn.close()

        def current_wal_session_version():
            con = sqlite3.connect(f"file:{standalone_db_path()}?mode=ro", uri=True, timeout=5.0)
            try:
                rows = con.execute("SELECT key, version FROM state_objects WHERE key LIKE 'sessions/%' ORDER BY key").fetchall()
                return tuple(rows)
            finally:
                con.close()

        try:
            write_login_js(config["user"], "userinfo")
            auth_start = len(events)
            Path("latest.cookie").unlink(missing_ok=True)
            Path("latest.setcookie").unlink(missing_ok=True)
            Path("userinfo-hold").unlink(missing_ok=True)
            Path("userinfo-held").unlink(missing_ok=True)
            login = browser("run-code", "--filename", "login.js")
            cookie = Path("latest.cookie").read_text().strip()
            auth_ev = count(auth_start, "keycloak authorization_code 200")
            assert len(auth_ev) == 1, auth_ev
            assert "ui_in_at=False" in auth_ev[0] and "ui_in_id=False" in auth_ev[0], (
                "userinfo_clearance must be strictly UserInfo-only (absent from access_token and id_token)",
                auth_ev[0],
            )
            login_ui = count(auth_start, "userinfo 200")
            assert len(login_ui) == 1 and "has_clearance=True" in login_ui[0], login_ui
            assert "userinfo-ok" in login, login
            login_ts = float(auth_ev[0].split()[0])

            init_ui_full = [hit_with_assertion(i, "userinfo") for i in range(REPLICA_COUNT)]
            init_id_full = [hit_with_assertion(i, "idonly") for i in range(REPLICA_COUNT)]
            assert all(r[0] == 200 and r[1] == "userinfo-ok" for r in init_ui_full), init_ui_full
            assert all(r[0] == 200 and r[1] == "idonly-ok" for r in init_id_full), init_id_full
            ui_exp_deltas = [r[2] - r[3] for r in init_ui_full]
            id_exp_deltas = [r[2] - r[3] for r in init_id_full]

            # Remove clearance-alpha at Keycloak while the browser stays active.
            kc_admin_remove_realm_role(config["user"], "clearance-alpha")
            marker = len(events)

            # Keep browser active before the 60s userInfoRefreshAge constant;
            # verify ZERO premature /userinfo calls occur before 60s.
            # With strict_idle_timeout=20s (2.0s session write interval),
            # hitting idonly. at 59.5s commits a session update so the 61.0s
            # userinfo. request falls inside the 2s interval (no idle write),
            # then +0.7s later (61.7s, >2.0s after 59.5s) idonly. commits a
            # competing strict-idle write while /userinfo is held.
            for wake_at in (12.0, 24.0, 36.0, 48.0, 59.5):
                time.sleep(max(0.0, login_ts + wake_at - time.time()))
                assert hit(0, "idonly") == (200, "idonly-ok")
                if wake_at < 59.0:
                    assert hit(0, "userinfo") == (200, "userinfo-ok")
                early_ui = count(marker, "userinfo ")
                assert len(early_ui) == 0, f"unexpected early /userinfo call before 60s refresh age: {early_ui}"
            t_mid = time.time()

            # Arm UserInfo hold and wait until strictly >= 60.8s after login
            # (past real 60s userInfoRefreshAge, <2s after t_mid=59.5s).
            Path("userinfo-held").unlink(missing_ok=True)
            Path("userinfo-hold").write_text("hold")
            time.sleep(max(0.0, login_ts + 60.8 - time.time()))

            competing_idle_committed = False
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    t_first_req = round(time.time() - login_ts, 3)
                    f_first_ui = pool.submit(hit_with_assertion, 0, "userinfo")
                    for _ in range(200):
                        if Path("userinfo-held").exists():
                            break
                        time.sleep(0.02)
                    assert Path("userinfo-held").exists(), "due /userinfo response was never held at >=60s"
                    held_info = Path("userinfo-held").read_text().strip()

                    # Wait past the 2.0s strict-idle write interval from t_mid so
                    # idonly. commits a competing strict-idle session write while
                    # /userinfo is held (and >1.1s after the 59.5s session write).
                    time.sleep(max(0.0, t_mid + 2.2 - time.time()))
                    if topology == "standalone":
                        ver_before = current_wal_session_version()
                    else:
                        commits_before = len(session_commits)
                    id_during = hit(1 if REPLICA_COUNT > 1 else 0, "idonly")
                    assert id_during == (200, "idonly-ok"), id_during
                    if topology == "standalone":
                        competing_idle_committed = current_wal_session_version() != ver_before
                    else:
                        competing_idle_committed = len(session_commits) > commits_before
                    assert competing_idle_committed, "idonly. did not commit competing strict-idle update while /userinfo was held"

                    # Release the held /userinfo response (has_clearance=False).
                    Path("userinfo-hold").unlink(missing_ok=True)
                    first_after_60s = f_first_ui.result()
            finally:
                Path("userinfo-hold").unlink(missing_ok=True)
                Path("userinfo-held").unlink(missing_ok=True)

            # Background refresh at 60s <= age < 120s must CAS-retry over the
            # competing idle write and converge all replicas to 403 within 8s.
            conv_deadline = time.monotonic() + 8.0
            post_ui_1 = []
            while time.monotonic() < conv_deadline:
                post_ui_1 = [hit_with_assertion(i, "userinfo") for i in range(REPLICA_COUNT)]
                if all(r[0] == 403 for r in post_ui_1):
                    break
                time.sleep(0.25)
            post_id_1 = [hit(i, "idonly") for i in range(REPLICA_COUNT)]
            time.sleep(1.0)
            post_ui_2 = [hit_with_assertion(i, "userinfo") for i in range(REPLICA_COUNT)]
            post_id_2 = [hit(i, "idonly") for i in range(REPLICA_COUNT)]

            all_ui_after = [first_after_60s] + post_ui_1 + post_ui_2
            cookie_cleared = any(
                any("_pomerium=;" in sc or "Max-Age=0" in sc or "expires=Thu, 01 Jan 1970" in sc for sc in r[4])
                for r in all_ui_after
            )
            ui_calls = count(marker, "userinfo ")
            ref_calls = count(marker, "refresh-request")
            print(
                f"userinfo-policy ({topology}) 60s/120s competing-idle-write race trace:\n"
                f"  login_tokens: ui_in_at=False ui_in_id=False login_userinfo={login_ui[0].split()[-2:]}\n"
                f"  assertion_exp: userinfo_deltas={ui_exp_deltas} vs idonly_deltas={id_exp_deltas}\n"
                f"  held_userinfo: t_req=+{t_first_req}s {held_info} competing_idle_committed={competing_idle_committed}\n"
                f"  first_after_60s: status={first_after_60s[0]} body={first_after_60s[1]!r}\n"
                f"  converged_all_replicas: userinfo={[(r[0], r[1]) for r in post_ui_1]} idonly={post_id_1}\n"
                f"  plus_1s_all_replicas: userinfo={[(r[0], r[1]) for r in post_ui_2]} idonly={post_id_2}\n"
                f"  cookie_cleared={cookie_cleared}, provider_calls_after_removal: userinfo={len(ui_calls)} ({[u.split()[-2:] for u in ui_calls]}), "
                f"refresh_POSTs={len(ref_calls)}",
                flush=True,
            )

            assert all(0 < d <= 120 for d in ui_exp_deltas), (
                f"userinfo. assertion exp must be bounded by 120s userInfoMaxAge: {ui_exp_deltas}"
            )
            assert all(r[0] == 403 for r in post_ui_1) and all(r[0] == 403 for r in post_ui_2), (
                f"expected confirmed 403 on all replicas after 60s UserInfo refresh: {[(r[0], r[1]) for r in post_ui_1]} / {[(r[0], r[1]) for r in post_ui_2]}"
            )
            assert not cookie_cleared, "dependent UserInfo policy denial must preserve the session cookie"
            assert post_id_1 == [(200, "idonly-ok")] * REPLICA_COUNT and post_id_2 == [(200, "idonly-ok")] * REPLICA_COUNT, (
                post_id_1,
                post_id_2,
            )
            assert 1 <= len(ui_calls) <= REPLICA_COUNT and all("has_clearance=False" in u for u in ui_calls), ui_calls
            assert len(ref_calls) == 0, f"unexpected OAuth refresh within 90s access_token lifetime (4/5=72s): {ref_calls}"

            # Also verify idonly. stays 200 past the 90s Keycloak access_token expiry
            # with ZERO additional UserInfo calls (and triggers 1 OAuth refresh).
            while time.time() < login_ts + 91.5:
                time.sleep(min(5.0, max(0.0, login_ts + 91.5 - time.time())))
                keep = hit(0, "idonly")
                assert keep == (200, "idonly-ok"), keep
            id_marker = len(events)
            post_exp_id = [hit(i, "idonly") for i in range(REPLICA_COUNT)]
            id_ui_calls = count(id_marker, "userinfo ")
            print(
                f"userinfo-policy ({topology}) post-access-token-expiry idonly check: "
                f"idonly={post_exp_id}, userinfo_calls={len(id_ui_calls)}",
                flush=True,
            )
            assert post_exp_id == [(200, "idonly-ok")] * REPLICA_COUNT, post_exp_id
            assert len(id_ui_calls) == 0, id_ui_calls
        finally:
            Path("userinfo-hold").unlink(missing_ok=True)
            Path("userinfo-held").unlink(missing_ok=True)
            kc_admin_set_realm_at_lifespan(FAULT_TTL)
            for i in range(REPLICA_COUNT):
                stop(i)
            for i in range(REPLICA_COUNT):
                start(i)
        return

    if scenario == "mcp-lifetime":
        # Verify MCP client lifetime parity across two distinct browser-session
        # termination events through real public Chrome + Keycloak + Core/Envoy:
        #   (A) natural browser session expiry (cookie_expire=12s) + restart:
        #       existing MCP AT is denied (403) and old browser cookie stays denied,
        #       while unspent MCP RT rotates ONCE against Keycloak via the single
        #       durable grant owner, mints a fresh session independent of browser
        #       record cleanup, and accesses upstream across restart without reviving
        #       the expired browser session.
        #   (B) explicit browser sign-out (/.pomerium/sign_out, cookie_expire=8h):
        #       terminal revocation — existing MCP AT is 403, old browser is denied,
        #       and unspent MCP RT fails with 400 invalid_grant and 0 Keycloak calls.
        pinned = None
        cb_url = f"http://127.0.0.1:{config['cb']}/cb"

        def chrome_browser_probe(tag):
            js_p = Path(f"mcp_life_probe_{tag}.js")
            js_p.write_text(
                f"""async (page) => {{
  const results = [];
  for (let i = 0; i < 3; i++) {{
    const resp = await page.context().request.get(
      "https://app.localhost.pomerium.io:{P}/private",
      {{ headers: {{ Accept: "application/json" }}, maxRedirects: 0 }}
    );
    const rep = Number(resp.headers()["x-lb-replica"] || "0");
    const txt = resp.status() === 200 ? (await resp.text()).trim() : "";
    results.push([resp.status(), rep, txt]);
  }}
  return JSON.stringify(results);
}}"""
            )
            out = browser("run-code", "--filename", str(js_p))
            m = re.search(r"### Result\s*\n(.*)", out, re.S)
            assert m, out
            val = json.loads(m.group(1).strip())
            if isinstance(val, str):
                val = json.loads(val)
            return [(int(st), int(rep), str(txt)) for st, rep, txt in val]

        def count_standalone_sessions():
            con = sqlite3.connect(f"file:{standalone_db_path()}?mode=ro", uri=True, timeout=5.0)
            try:
                rows = con.execute("SELECT key FROM state_objects WHERE key LIKE 'sessions/%'").fetchall()
                return len(rows)
            finally:
                con.close()

        def issue_mcp_via_chrome(tag, client_name):
            reg_body = json.dumps(
                {
                    "client_name": client_name,
                    "redirect_uris": [cb_url],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                }
            )
            st, dcr_rep, _, body = public_req(
                "mcp",
                "POST",
                "/.pomerium/mcp/register",
                body=reg_body,
                extra_headers={"Content-Type": "application/json"},
            )
            assert st in (200, 201), (tag, st, dcr_rep, body[:200])
            cid = json.loads(body)["client_id"]
            verifier = secrets.token_urlsafe(48)
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                .rstrip(b"=")
                .decode()
            )
            state = f"st-{tag}"
            q = urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": cb_url,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": state,
                }
            )
            auth_url = f"https://mcp.localhost.pomerium.io:{P}/.pomerium/mcp/authorize?{q}"
            ev_mark = len(events)
            js_p = Path(f"mcp_life_{tag}.js")
            js_p.write_text(
                f"""async (page) => {{
  await page.context().clearCookies();
  await page.goto("https://app.localhost.pomerium.io:{P}/private");
  await page.getByRole("textbox", {{ name: "Username or email" }}).fill({json.dumps(config["user"])});
  await page.getByRole("textbox", {{ name: "Password" }}).fill({json.dumps(config["pw"])});
  await page.getByRole("button", {{ name: "Sign In" }}).click();
  await page.waitForURL("https://app.localhost.pomerium.io:{P}/private", {{ timeout: 20000 }});
  await page.goto({json.dumps(auth_url)}, {{ waitUntil: "domcontentloaded" }});
  await page.getByText("Authorize this MCP client?").waitFor({{ state: "visible", timeout: 15000 }});
  await Promise.all([
    page.waitForURL((u) => u.href.startsWith({json.dumps(cb_url)}), {{ timeout: 20000 }}),
    page.getByRole("button", {{ name: "Authorize" }}).click(),
  ]);
  const parsed = new URL(page.url());
  const code = parsed.searchParams.get("code") || "";
  if (!code) throw new Error("missing code on " + parsed.pathname);
  return JSON.stringify({{ code, state: parsed.searchParams.get("state") || "" }});
}}"""
            )
            out = browser("run-code", "--filename", str(js_p))
            m = re.search(r"### Result\s*\n(.*)", out, re.S)
            assert m, out
            res_obj = json.loads(m.group(1).strip())
            if isinstance(res_obj, str):
                res_obj = json.loads(res_obj)
            assert res_obj["state"] == state
            login_ev = count(ev_mark, "keycloak authorization_code 200")
            assert len(login_ev) == 1, login_ev
            login_ts = float(login_ev[0].split()[0])
            init_dig = login_ev[0].split()[5]

            st, tok_rep, _, body = public_req(
                "mcp",
                "POST",
                "/.pomerium/mcp/token",
                body=urllib.parse.urlencode(
                    {
                        "grant_type": "authorization_code",
                        "code": res_obj["code"],
                        "client_id": cid,
                        "redirect_uri": cb_url,
                        "code_verifier": verifier,
                    }
                ),
                extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            assert st == 200, (tag, st, tok_rep, body[:200])
            tok = json.loads(body)
            # Confirm initial browser cookie AND initial MCP access_token reach upstream across all replicas.
            init_browser = chrome_browser_probe(f"{tag}_init")
            assert all(r[0] == 200 and r[2] == "upstream " + init_dig for r in init_browser), [
                (r[0], r[1], r[2][:24]) for r in init_browser
            ]
            init_hits = [
                public_req("mcp", "GET", "/private", extra_headers={"Authorization": "Bearer " + tok["access_token"]})
                for _ in range(3)
            ]
            assert all(r[0] == 200 and r[3] == "upstream " + init_dig for r in init_hits), [
                (r[0], r[1], r[3][:24]) for r in init_hits
            ]
            assert {r[1] for r in init_hits} == EXPECTED_REPLICAS, [r[1] for r in init_hits]
            return cid, tok["access_token"], tok["refresh_token"], login_ts, init_dig, dcr_rep, tok_rep, [r[1] for r in init_hits]

        def restart_for_durability(ce):
            if topology == "standalone":
                stop(0, kill=True)
                start(0, cookie_expire=ce)
                return "standalone_sigkill_reopen_wal"
            stop(1, kill=True)
            start(1, cookie_expire=ce)
            return "ha_kill_replace_replica_2"

        # --- Case A: Source browser session expires naturally (cookie_expire=12s) ---
        for i in range(REPLICA_COUNT):
            stop(i)
        for i in range(REPLICA_COUNT):
            start(i, cookie_expire="12s")
        sessions_before_a = count_standalone_sessions() if topology == "standalone" else -1
        cid_a, at_a, rt_a, login_ts_a, dig_a, dcr_a, tok_a, init_reps_a = issue_mcp_via_chrome(
            "expiry", "lifetime-expiry-client"
        )
        # Wait past 12s browser cookie_expire (while MCP RefreshTokenTTL is still valid and unspent).
        time.sleep(max(0, login_ts_a + 13.5 - time.time()))
        swept_before_refresh = False
        if topology == "standalone":
            # Wait for background SweepExpired (6s ticker for 12s TTL) to physically remove
            # the expired browser session record from SQLite WAL before refreshing MCP.
            sweep_deadline = time.time() + 10.0
            while time.time() < sweep_deadline:
                if count_standalone_sessions() <= sessions_before_a:
                    swept_before_refresh = True
                    break
                time.sleep(0.25)
        restart_kind_a = restart_for_durability("12s")

        ev_a = len(events)
        bmark_a = len(bucket_ops)
        req_a = len(bucket_requests)
        # 1. Old browser cookie MUST be denied before MCP refresh.
        old_browser_pre_a = chrome_browser_probe("expiry_pre_refresh")
        # 2. Existing MCP access_token (bound to expired source session) MUST be denied.
        pre_ref_hits_a = [
            public_req("mcp", "GET", "/private", extra_headers={"Authorization": "Bearer " + at_a})
            for _ in range(3)
        ]
        # 3. Still-unspent MCP refresh_token MUST rotate once via single durable grant owner.
        ref_st_a, ref_rep_a, _, ref_body_a = public_req(
            "mcp",
            "POST",
            "/.pomerium/mcp/token",
            body=urllib.parse.urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": rt_a,
                    "client_id": cid_a,
                }
            ),
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        ref_err_a = ""
        new_rt_a = ""
        post_ref_hits_a = []
        post_restart_hits_a = []
        old_browser_post_a = []
        if ref_st_a == 200:
            ref_tok_a = json.loads(ref_body_a)
            new_at_a = ref_tok_a["access_token"]
            new_rt_a = ref_tok_a["refresh_token"]
            post_ref_hits_a = [
                public_req("mcp", "GET", "/private", extra_headers={"Authorization": "Bearer " + new_at_a})
                for _ in range(3)
            ]
            restart_for_durability("12s")
            post_restart_hits_a = [
                public_req("mcp", "GET", "/private", extra_headers={"Authorization": "Bearer " + new_at_a})
                for _ in range(3)
            ]
            old_browser_post_a = chrome_browser_probe("expiry_post_refresh")
        else:
            try:
                ref_err_a = json.loads(ref_body_a).get("error", ref_body_a[:80])
            except Exception:
                ref_err_a = ref_body_a[:80]
        kc_posts_a = len(count(ev_a, "refresh-request"))
        kc_200_a_ev = count(ev_a, "keycloak refresh_token 200")
        kc_200_a = len(kc_200_a_ev)
        rot_dig_a = kc_200_a_ev[0].split()[5] if kc_200_a_ev else ""
        wire_a, crl_a = summarize_wire(bmark_a, req_a)
        print(
            f"mcp-lifetime ({topology}) CASE_A_SOURCE_BROWSER_SESSION_EXPIRED (cookie_expire=12s, {restart_kind_a}, wal_browser_swept={swept_before_refresh}):\n"
            f"  setup: dcr_rep={dcr_a}, tok_rep={tok_a}, init_mcp_upstream=3/3 200 (replicas={init_reps_a}, token={dig_a})\n"
            f"  old_browser_pre_refresh: {[(r[0], r[1]) for r in old_browser_pre_a]}\n"
            f"  existing_mcp_at_after_expiry: {[(r[0], r[1]) for r in pre_ref_hits_a]}\n"
            f"  unspent_mcp_refresh: status={ref_st_a}, replica={ref_rep_a}, error={ref_err_a!r}, rotated_rt={bool(new_rt_a and new_rt_a != rt_a)}, token={dig_a}->{rot_dig_a}\n"
            f"  post_refresh_upstream: {[(r[0], r[1], r[3][:24]) for r in post_ref_hits_a]}\n"
            f"  post_second_restart_upstream: {[(r[0], r[1], r[3][:24]) for r in post_restart_hits_a]}\n"
            f"  old_browser_post_refresh: {[(r[0], r[1]) for r in old_browser_post_a]}\n"
            f"  wire: keycloak_refresh_POSTs={kc_posts_a}, keycloak_refresh_200={kc_200_a}, bucket_req={wire_a}, bg_crl_reads={crl_a}, throttled_429={len(limits)}",
            flush=True,
        )
        if topology == "standalone":
            assert swept_before_refresh, "expected expired browser session to be swept from standalone WAL before MCP refresh"
        assert all(r[0] in (302, 401, 403) for r in old_browser_pre_a), [
            (r[0], r[1]) for r in old_browser_pre_a
        ]
        assert all(r[0] in (401, 403) for r in pre_ref_hits_a) and {r[1] for r in pre_ref_hits_a} == EXPECTED_REPLICAS, [
            (r[0], r[1]) for r in pre_ref_hits_a
        ]
        assert ref_st_a == 200, (
            f"expected unspent MCP refresh_token to succeed after natural browser expiry, got {ref_st_a} error={ref_err_a!r}"
        )
        assert new_rt_a and new_rt_a != rt_a, "MCP refresh_token did not rotate"
        assert kc_posts_a == 1 and kc_200_a == 1 and rot_dig_a and rot_dig_a != dig_a, (
            kc_posts_a,
            kc_200_a,
            dig_a,
            rot_dig_a,
        )
        assert all(r[0] == 200 and r[3] == "upstream " + rot_dig_a for r in post_ref_hits_a), [
            (r[0], r[1], r[3][:24]) for r in post_ref_hits_a
        ]
        assert {r[1] for r in post_ref_hits_a} == EXPECTED_REPLICAS, [r[1] for r in post_ref_hits_a]
        assert all(r[0] == 200 and r[3] == "upstream " + rot_dig_a for r in post_restart_hits_a), [
            (r[0], r[1], r[3][:24]) for r in post_restart_hits_a
        ]
        assert {r[1] for r in post_restart_hits_a} == EXPECTED_REPLICAS, [r[1] for r in post_restart_hits_a]
        assert all(r[0] in (302, 401, 403) for r in old_browser_post_a), (
            "expired browser session must NEVER be revived by MCP refresh",
            [(r[0], r[1]) for r in old_browser_post_a],
        )

        # --- Case B: Explicit browser sign-out (/.pomerium/sign_out, cookie_expire=8h) ---
        for i in range(REPLICA_COUNT):
            stop(i)
        for i in range(REPLICA_COUNT):
            start(i, cookie_expire="8h")
        cid_b, at_b, rt_b, _, dig_b, dcr_b, tok_b, init_reps_b = issue_mcp_via_chrome(
            "signout", "lifetime-signout-client"
        )
        # Allow >1s after grant seed before sign-out tombstones the same grant object.
        time.sleep(1.1)
        browser(
            "run-code",
            f'async page=>{{await page.goto("https://app.localhost.pomerium.io:{P}/.pomerium/sign_out", {{waitUntil: "domcontentloaded"}})}}',
        )
        time.sleep(1.5)
        restart_kind_b = restart_for_durability("8h")
        time.sleep(3.0)

        ev_b = len(events)
        bmark_b = len(bucket_ops)
        req_b = len(bucket_requests)
        old_browser_b = chrome_browser_probe("signout_post")
        pre_ref_hits_b = [
            public_req("mcp", "GET", "/private", extra_headers={"Authorization": "Bearer " + at_b})
            for _ in range(3)
        ]
        ref_st_b, ref_rep_b, _, ref_body_b = public_req(
            "mcp",
            "POST",
            "/.pomerium/mcp/token",
            body=urllib.parse.urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": rt_b,
                    "client_id": cid_b,
                }
            ),
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        ref_err_b = ""
        if ref_st_b != 200:
            try:
                ref_err_b = json.loads(ref_body_b).get("error", ref_body_b[:80])
            except Exception:
                ref_err_b = ref_body_b[:80]
        kc_posts_b = len(count(ev_b, "refresh-request"))
        kc_200_b = len(count(ev_b, "keycloak refresh_token 200"))
        wire_b, crl_b = summarize_wire(bmark_b, req_b)
        print(
            f"mcp-lifetime ({topology}) CASE_B_EXPLICIT_BROWSER_SIGNOUT (cookie_expire=8h, {restart_kind_b}):\n"
            f"  setup: dcr_rep={dcr_b}, tok_rep={tok_b}, init_mcp_upstream=3/3 200 (replicas={init_reps_b}, token={dig_b})\n"
            f"  old_browser_after_signout: {[(r[0], r[1]) for r in old_browser_b]}\n"
            f"  existing_mcp_at_after_signout: {[(r[0], r[1]) for r in pre_ref_hits_b]}\n"
            f"  unspent_mcp_refresh: status={ref_st_b}, replica={ref_rep_b}, error={ref_err_b!r}, must_reauthorize={ref_st_b != 200}\n"
            f"  wire: keycloak_refresh_POSTs={kc_posts_b}, keycloak_refresh_200={kc_200_b}, bucket_req={wire_b}, bg_crl_reads={crl_b}, throttled_429={len(limits)}",
            flush=True,
        )
        assert all(r[0] in (302, 401, 403) for r in old_browser_b), [(r[0], r[1]) for r in old_browser_b]
        assert all(r[0] in (401, 403) for r in pre_ref_hits_b) and {r[1] for r in pre_ref_hits_b} == EXPECTED_REPLICAS, [
            (r[0], r[1]) for r in pre_ref_hits_b
        ]
        assert ref_st_b == 400 and ref_err_b == "invalid_grant", (ref_st_b, ref_rep_b, ref_err_b)
        assert kc_posts_b == 0 and kc_200_b == 0, (kc_posts_b, kc_200_b)
        return

    if scenario == "delegated-upstreams":
        # Shared app calling two distinct delegated OAuth upstreams (upstream-alpha,
        # upstream-beta) for two real signed-in viewers (casey, morgan) in isolated
        # Chrome browser contexts through public non-sticky Core + Envoy.
        pinned = None
        cb_url = f"http://127.0.0.1:{config['cb']}/cb"
        viewers = [config["user"], config["viewer2"]]
        upstreams = ["alpha", "beta"]
        expected_aud = {u: f"https://upstream-{u}.example.test" for u in upstreams}
        expected_azp = {u: f"upstream-{u}" for u in upstreams}

        # 1. Shared app registers one public MCP client per upstream route (shared by both viewers).
        shared_clients = {}
        dcr_replicas = {}
        for u in upstreams:
            reg_body = json.dumps(
                {
                    "client_name": f"shared-app-{u}",
                    "redirect_uris": [cb_url],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                }
            )
            st, rep, _, body = public_req(
                f"mcp-{u}",
                "POST",
                "/.pomerium/mcp/register",
                body=reg_body,
                extra_headers={"Content-Type": "application/json"},
            )
            assert st in (200, 201), (u, st, rep, body[:200])
            shared_clients[u] = json.loads(body)["client_id"]
            dcr_replicas[u] = rep

        # Pre-generate PKCE verifier/challenge pairs for all 4 (viewer, upstream) authorizations.
        pkce = {}
        auth_urls = {}
        for v in viewers:
            for u in upstreams:
                verifier = secrets.token_urlsafe(48)
                challenge = (
                    base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                    .rstrip(b"=")
                    .decode()
                )
                state = f"st-{v}-{u}"
                q = urllib.parse.urlencode(
                    {
                        "response_type": "code",
                        "client_id": shared_clients[u],
                        "redirect_uri": cb_url,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": state,
                    }
                )
                pkce[(v, u)] = (verifier, state)
                auth_urls[f"{v}:{u}"] = f"https://mcp-{u}.localhost.pomerium.io:{P}/.pomerium/mcp/authorize?{q}"

        # 2. Both viewers sign in via real Chrome contexts, operate the real
        #    rendered MCPConsentPage.tsx UI controls (clicking Deny first on a
        #    fresh viewer/client pair, then starting a new request and clicking
        #    Authorize), and complete the real Keycloak upstream-alpha &
        #    upstream-beta OAuth flows.
        auth_start = len(events)
        js_path = Path("delegated_consent.js")
        js_path.write_text(
            f"""async (page) => {{
  const browserObj = page.context().browser();
  const viewers = {json.dumps(viewers)};
  const upstreams = {json.dumps(upstreams)};
  const pw = {json.dumps(config["pw"])};
  const authUrls = {json.dumps(auth_urls)};
  const cbUrl = {json.dumps(cb_url)};
  const out = {{}};
  let deniedFirst = null;
  for (const v of viewers) {{
    const ctx = await browserObj.newContext({{ ignoreHTTPSErrors: true }});
    const p = await ctx.newPage();
    await p.goto("https://app.localhost.pomerium.io:{P}/private");
    await p.getByRole("textbox", {{ name: "Username or email" }}).fill(v);
    await p.getByRole("textbox", {{ name: "Password" }}).fill(pw);
    await p.getByRole("button", {{ name: "Sign In" }}).click();
    await p.waitForURL("https://app.localhost.pomerium.io:{P}/private", {{ timeout: 20000 }});
    for (const u of upstreams) {{
      const target = authUrls[`${{v}}:${{u}}`];
      await p.goto(target, {{ waitUntil: "domcontentloaded" }});
      await p.getByText("Authorize this MCP client?").waitFor({{ state: "visible", timeout: 15000 }});
      await p.getByText(`shared-app-${{u}}`).waitFor({{ state: "visible", timeout: 15000 }});
      const denyBtn = p.getByRole("button", {{ name: "Deny" }});
      const authBtn = p.getByRole("button", {{ name: "Authorize" }});
      await denyBtn.waitFor({{ state: "visible", timeout: 15000 }});
      await authBtn.waitFor({{ state: "visible", timeout: 15000 }});

      // On the fresh (casey, alpha) pair, click Deny first and verify access_denied with no code.
      if (v === viewers[0] && u === upstreams[0]) {{
        await Promise.all([
          p.waitForURL((urlObj) => urlObj.href.startsWith(cbUrl), {{ timeout: 20000 }}),
          denyBtn.click(),
        ]);
        const deniedUrl = new URL(p.url());
        deniedFirst = {{
          viewer: v,
          upstream: u,
          error: deniedUrl.searchParams.get("error") || "",
          hasCode: Boolean(deniedUrl.searchParams.get("code")),
          state: deniedUrl.searchParams.get("state") || "",
          denyTs: Date.now() / 1000,
        }};
        if (deniedFirst.error !== "access_denied" || deniedFirst.hasCode) {{
          throw new Error(`Expected access_denied without code on Deny, got ${{JSON.stringify(deniedFirst)}}`);
        }}
        // Start a brand-new authorization request; Deny must not be remembered.
        await p.goto(target, {{ waitUntil: "domcontentloaded" }});
        await p.getByText("Authorize this MCP client?").waitFor({{ state: "visible", timeout: 15000 }});
        await p.getByRole("button", {{ name: "Authorize" }}).waitFor({{ state: "visible", timeout: 15000 }});
      }}

      await Promise.all([
        p.waitForURL((urlObj) => urlObj.href.startsWith(cbUrl), {{ timeout: 20000 }}),
        p.getByRole("button", {{ name: "Authorize" }}).click(),
      ]);
      const parsed = new URL(p.url());
      const code = parsed.searchParams.get("code") || "";
      const st = parsed.searchParams.get("state") || "";
      if (!code) throw new Error(`Missing MCP code for ${{v}}:${{u}} error=${{parsed.searchParams.get("error") || ""}}`);
      out[`${{v}}:${{u}}`] = {{ code, state: st }};
    }}
    await ctx.close();
  }}
  return JSON.stringify({{ deniedFirst, codes: out }});
}}"""
        )
        raw_consent = browser("run-code", "--filename", str(js_path))
        m_res = re.search(r"### Result\s*\n(.*)", raw_consent, re.S)
        assert m_res, f"Could not parse delegated_consent result:\n{raw_consent}"
        consent_payload = json.loads(m_res.group(1).strip())
        if isinstance(consent_payload, str):
            consent_payload = json.loads(consent_payload)
        denied_first = consent_payload["deniedFirst"]
        val_c = consent_payload["codes"]
        assert (
            denied_first
            and denied_first["error"] == "access_denied"
            and not denied_first["hasCode"]
            and denied_first["state"] == pkce[(viewers[0], upstreams[0])][1]
        ), denied_first

        # Verify Keycloak issued 6 authorization_code exchanges: 2 browser logins (pomerium) + 4 delegated upstreams,
        # and ZERO upstream-alpha/beta exchanges occurred before the Deny click completed.
        def _kc_field(line, key):
            toks = line.split()
            return toks[toks.index(key) + 1]

        auth_codes = count(auth_start, "keycloak authorization_code 200")
        auth_by_client = collections.Counter(_kc_field(line, "client") for line in auth_codes)
        assert auth_by_client == {"pomerium": 2, "upstream-alpha": 2, "upstream-beta": 2}, (
            dict(auth_by_client),
            len(auth_codes),
        )
        pre_deny_upstream = [
            line
            for line in auth_codes
            if _kc_field(line, "client") in ("upstream-alpha", "upstream-beta")
            and float(line.split()[0]) <= denied_first["denyTs"]
        ]
        assert not pre_deny_upstream, f"upstream exchange happened before Deny completed: {pre_deny_upstream}"
        print(
            f"delegated-upstreams ({topology}) real UI consent OK: "
            f"deny_first={{viewer={denied_first['viewer']}, upstream={denied_first['upstream']}, "
            f"error={denied_first['error']}, has_code={denied_first['hasCode']}, pre_deny_upstream_exchanges=0}} "
            f"then clicked Authorize on MCPConsentPage.tsx for all 4 pairs",
            flush=True,
        )
        delegated_init_ts = max(
            float(line.split()[0]) for line in auth_codes if _kc_field(line, "client") in ("upstream-alpha", "upstream-beta")
        )

        # 3. Shared app exchanges all 4 MCP authorization codes for bearer tokens (public /token, no cookies).
        mcp_tokens = {}
        token_replicas = {}
        for v in viewers:
            for u in upstreams:
                entry = val_c[f"{v}:{u}"]
                verifier, expected_state = pkce[(v, u)]
                assert entry["state"] == expected_state, (v, u, entry["state"], expected_state)
                st, rep, _, body = public_req(
                    f"mcp-{u}",
                    "POST",
                    "/.pomerium/mcp/token",
                    body=urllib.parse.urlencode(
                        {
                            "grant_type": "authorization_code",
                            "code": entry["code"],
                            "client_id": shared_clients[u],
                            "redirect_uri": cb_url,
                            "code_verifier": verifier,
                        }
                    ),
                    extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert st == 200, (v, u, st, rep, body[:200])
                tok = json.loads(body)
                mcp_tokens[(v, u)] = (tok["access_token"], tok["refresh_token"])
                token_replicas[(v, u)] = rep

        print(
            f"delegated-upstreams ({topology}) setup OK: dcr_replicas={dcr_replicas} "
            f"token_replicas={token_replicas} kc_auth_codes={dict(auth_by_client)}",
            flush=True,
        )

        # 4. Phase 1: Call both delegated upstreams for both viewers through non-sticky public TLS LB.
        init_digests = {}
        init_exps = {}
        viewer_subs = {}
        for v in viewers:
            for u in upstreams:
                at = mcp_tokens[(v, u)][0]
                calls = [
                    public_req(f"mcp-{u}", "GET", "/data", extra_headers={"Authorization": "Bearer " + at})
                    for _ in range(3)
                ]
                reps = [c[1] for c in calls]
                assert set(reps) == EXPECTED_REPLICAS, (v, u, reps)
                bodies = []
                for st, rep, _, body in calls:
                    assert st == 200, (v, u, st, rep, body[:300])
                    bodies.append(json.loads(body))
                subs = {b["sub"] for b in bodies}
                users = {b["user"] for b in bodies}
                azps = {b["azp"] for b in bodies}
                digs = {b["token_digest"] for b in bodies}
                assert len(subs) == 1 and users == {v} and azps == {expected_azp[u]} and len(digs) == 1, bodies
                assert all(expected_aud[u] in b["aud"] for b in bodies), bodies
                sub = next(iter(subs))
                if v in viewer_subs:
                    assert viewer_subs[v] == sub, (v, viewer_subs[v], sub)
                else:
                    viewer_subs[v] = sub
                init_digests[(v, u)] = next(iter(digs))
                init_exps[(v, u)] = bodies[0]["exp"]
                print(
                    f"delegated-upstreams ({topology}) phase1 ({v} -> {u}): "
                    f"3/3 200 replicas={reps} sub={sub[:12]} user={v} aud={bodies[0]['aud']} azp={bodies[0]['azp']} exp={bodies[0]['exp']} token={init_digests[(v, u)]}",
                    flush=True,
                )
        assert viewer_subs["casey"] != viewer_subs["morgan"], viewer_subs
        assert len(set(init_digests.values())) == 4, init_digests

        assert not count(auth_start, "refresh-request"), "initial consent crossed the refresh threshold"
        # 5. Restart/replace replica (HA) or SIGKILL+reopen WAL (standalone), wait until every initial
        #    token's observed exp has passed, then concurrently call all 4 (viewer, upstream) pairs.
        if topology == "standalone":
            assert standalone_db_path().exists() and standalone_db_path().stat().st_size > 0
            stop(0, kill=True)
            start(0)
            print("delegated-upstreams (standalone) SIGKILL + reopened exact same file:// SQLite WAL before rotation", flush=True)
        else:
            stop(1, kill=True)
            start(1)
            print("delegated-upstreams (ha) killed & replaced replica 2 before rotation", flush=True)

        marker = len(events)
        bmark = len(bucket_ops)
        req_mark = len(bucket_requests)
        wait_until = max(max(init_exps.values()) + 0.5, delegated_init_ts + FAULT_TTL + 1.5)
        time.sleep(max(0, wait_until - time.time()))
        assert not count(marker, "refresh-request"), "unexpected background refresh"

        tasks = [(v, u, i) for v in viewers for u in upstreams for i in range(3)]
        barrier = threading.Barrier(len(tasks))

        def call_pair(item):
            v, u, _ = item
            at = mcp_tokens[(v, u)][0]
            barrier.wait(timeout=10)
            st, rep, _, body = public_req(
                f"mcp-{u}", "GET", "/data", extra_headers={"Authorization": "Bearer " + at}
            )
            return (v, u, st, rep, body)

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as exec_pool:
            rot_results = list(exec_pool.map(call_pair, tasks))

        by_pair = collections.defaultdict(list)
        for v, u, st, rep, body in rot_results:
            assert st == 200, (v, u, st, rep, body[:300])
            by_pair[(v, u)].append((rep, json.loads(body)))

        rot_digests = {}
        for v in viewers:
            for u in upstreams:
                entries = by_pair[(v, u)]
                reps = [r for r, _ in entries]
                bodies = [b for _, b in entries]
                subs = {b["sub"] for b in bodies}
                users = {b["user"] for b in bodies}
                azps = {b["azp"] for b in bodies}
                digs = {b["token_digest"] for b in bodies}
                assert len(entries) == 3 and subs == {viewer_subs[v]} and users == {v}, (v, u, bodies)
                assert azps == {expected_azp[u]} and all(expected_aud[u] in b["aud"] for b in bodies), (v, u, bodies)
                assert len(digs) == 1, (v, u, digs)
                new_dig = next(iter(digs))
                assert new_dig != init_digests[(v, u)], f"delegated token did not rotate for ({v}, {u})"
                rot_digests[(v, u)] = new_dig
                print(
                    f"delegated-upstreams ({topology}) phase2-rotated ({v} -> {u}): "
                    f"3/3 200 replicas={reps} sub={viewer_subs[v][:12]} user={v} aud={bodies[0]['aud']} "
                    f"azp={bodies[0]['azp']} token={init_digests[(v, u)]}->{new_dig}",
                    flush=True,
                )
        assert len(set(rot_digests.values())) == 4, rot_digests
        all_rot_reps = {rep for _, _, _, rep, _ in rot_results}
        assert all_rot_reps == EXPECTED_REPLICAS, (all_rot_reps, EXPECTED_REPLICAS)

        attempts = count(marker, "refresh-request")
        accept = count(marker, "keycloak refresh_token 200")
        infos = count(marker, "userinfo ")
        ref_by_client_user = collections.Counter(
            (_kc_field(line, "client"), _kc_field(line, "user")) for line in accept
        )
        req_wire, bg_crl = summarize_wire(bmark, req_mark)
        print(
            f"delegated-upstreams ({topology}) rotation wire summary: "
            f"keycloak_refresh_POSTs={len(attempts)}, keycloak_refresh_200={len(accept)}, "
            f"by_client_user={dict(ref_by_client_user)}, userinfo={len(infos)}, "
            f"bucket_wire={{req={req_wire}, bg_crl_reads={bg_crl}, throttled_429={len(limits)}}}",
            flush=True,
        )
        assert len(attempts) == 6 and len(accept) == 6, (len(attempts), len(accept), dict(ref_by_client_user))
        assert ref_by_client_user == {
            ("pomerium", "casey"): 1,
            ("pomerium", "morgan"): 1,
            ("upstream-alpha", "casey"): 1,
            ("upstream-alpha", "morgan"): 1,
            ("upstream-beta", "casey"): 1,
            ("upstream-beta", "morgan"): 1,
        }, dict(ref_by_client_user)
        assert not infos, infos
        return

    pinned = 0 if scenario == "ha" else None
    username = config["large_user"] if scenario == "large-claims" else config["user"]
    host_prefix = "idonly" if scenario == "identity-only" else "app"
    write_login_js(username, host_prefix)
    auth_start = len(events)
    Path("latest.cookie").unlink(missing_ok=True)
    Path("latest.setcookie").unlink(missing_ok=True)
    login = browser("run-code", "--filename", "login.js")
    cookie = Path("latest.cookie").read_text().strip()
    set_cookie_hdr = Path("latest.setcookie").read_text().strip()
    auth = count(auth_start, "keycloak authorization_code 200")
    assert not count(auth_start, "refresh-request"), (
        "Unexpected refresh at login",
        count(auth_start, "refresh-request"),
    )
    assert len(auth) == 1, "Chrome login failed"
    initial = auth[0].split()[5]
    if host_prefix == "app":
        assert initial in login, "Chrome login did not reach upstream"
    edges = [1 + int(x.split()[2]) for x in events[auth_start:] if " edge " in x]
    print(f"{scenario} ({topology}) Chrome login, replica sequence", edges, flush=True)
    if scenario == "ha" or topology == "standalone":
        assert set(edges) == {1}, edges
    else:
        assert len(set(edges)) >= 2, edges

    if scenario == "browser-mcp":
        # One browser login in Chrome, then acquire an MCP refresh token through
        # the real public TLS endpoints (DCR -> /authorize -> consent -> /token)
        # routed non-stickily across replicas. Race parallel page fetches from
        # the signed-in Chrome tab (browser cookie jar, no Python Cookie header)
        # against a public MCP /token refresh sharing that exact rotating
        # Keycloak grant. Prove real overlap at the test proxy with BOTH request
        # paths simultaneously in flight BEFORE releasing the held Keycloak
        # refresh_token response (gen 0: browser arrives first; gen 1: MCP
        # arrives first after replica kill+replace or standalone WAL reopen).
        init_browser = chrome_fetch_private("init", 3)
        init_browser_reps = [r[1] for r in init_browser]
        assert all(r[0] == 200 and r[2] == "upstream " + initial for r in init_browser), (
            [(r[0], r[1], r[2][:40]) for r in init_browser]
        )
        assert set(init_browser_reps) == EXPECTED_REPLICAS, init_browser_reps

        # 1. Dynamic client registration on public https://mcp.localhost.pomerium.io:<P>
        redirect_uri = "http://127.0.0.1:18765/callback"
        reg_body = json.dumps(
            {
                "client_name": "browser-mcp-race-client",
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            }
        )
        st, dcr_rep, _, body = public_req(
            "mcp",
            "POST",
            "/.pomerium/mcp/register",
            body=reg_body,
            extra_headers={"Content-Type": "application/json"},
        )
        assert st in (200, 201), (st, dcr_rep, body[:200])
        client_id = json.loads(body)["client_id"]

        # 2. PKCE + /authorize + consent + redirect via non-sticky public TLS LB.
        verifier = secrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        auth_query = urllib.parse.urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "race-state-1",
            }
        )
        st, authz_rep, hdrs, body = public_req(
            "mcp",
            "GET",
            "/.pomerium/mcp/authorize?" + auth_query,
            extra_headers={"Cookie": cookie},
        )
        consent_rep = 0
        code_rep = 0
        if st == 200:
            m = re.search(r'"authReqId"\s*:\s*"([^"]+)"', body)
            assert m, f"consent page missing authReqId: {body[:400]}"
            auth_req_id = m.group(1)
            st, consent_rep, hdrs, body = public_req(
                "mcp",
                "POST",
                "/.pomerium/mcp/authorize?" + auth_query,
                body=urllib.parse.urlencode({"auth_req_id": auth_req_id, "confirm": "true"}),
                extra_headers={
                    "Cookie": cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            assert st in (302, 303), (st, consent_rep, body[:200])
            loc_path = urllib.parse.urlsplit(hdrs["location"])
            rel_loc = loc_path.path + ("?" + loc_path.query if loc_path.query else "")
            st, code_rep, hdrs, body = public_req(
                "mcp",
                "GET",
                rel_loc,
                extra_headers={"Cookie": cookie},
            )
        assert st == 302 and hdrs.get("location", "").startswith(redirect_uri), (
            st,
            code_rep,
            body[:200],
        )
        auth_code = urllib.parse.parse_qs(urllib.parse.urlsplit(hdrs["location"]).query)["code"][0]

        # 3. Exchange authorization code on public /.pomerium/mcp/token (no cookie).
        st, tok_rep, _, body = public_req(
            "mcp",
            "POST",
            "/.pomerium/mcp/token",
            body=urllib.parse.urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                }
            ),
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st == 200, (st, tok_rep, body[:200])
        tok = json.loads(body)
        at, rt = tok["access_token"], tok["refresh_token"]
        st, mcp_init_rep, _, mcp_body = public_req(
            "mcp", "GET", "/private", extra_headers={"Authorization": "Bearer " + at}
        )
        assert st == 200 and mcp_body == "upstream " + initial, (st, mcp_init_rep, mcp_body)
        onboarding_reps = [r for r in (dcr_rep, authz_rep, consent_rep, code_rep, tok_rep, mcp_init_rep) if r]
        print(
            f"browser-mcp ({topology}) setup OK: client_id={client_id[:12]} initial={initial} "
            f"init_browser_replicas={init_browser_reps} mcp_onboarding_replicas={onboarding_reps}",
            flush=True,
        )
        if topology == "ha":
            assert set(onboarding_reps) == EXPECTED_REPLICAS, onboarding_reps

        prior = auth[0].split()
        spent_rt = rt
        for gen_idx in range(2):
            if gen_idx == 1:
                if topology == "standalone":
                    assert standalone_db_path().exists() and standalone_db_path().stat().st_size > 0
                    stop(0, kill=True)
                    start(0)
                    print("browser-mcp (standalone) SIGKILL + reopened exact same file:// SQLite WAL before gen 1", flush=True)
                else:
                    stop(1, kill=True)
                    start(1)
                    print("browser-mcp (ha) killed & replaced replica 2 before gen 1", flush=True)

            start_time = float(prior[0])
            marker = len(events)
            bmark = len(bucket_ops)
            req_mark = len(bucket_requests)
            time.sleep(max(0, start_time + 16.0 - time.time()))
            assert not count(marker, "refresh-request"), "unexpected background refresh"

            # Arm Keycloak proxy hold so we causally prove the intended winner
            # direction and proxy-observed overlap:
            # 1. Start ONLY the intended first caller (gen 0: Chrome tab; gen 1: MCP /token).
            # 2. Assert its request is forwarded to Envoy AND its Keycloak refresh_token
            #    200 response is held while the second caller has not even started.
            # 3. ONLY THEN launch the second caller and assert it is forwarded to Envoy
            #    while the first caller's Keycloak response is STILL held.
            # 4. ONLY THEN release the held Keycloak response.
            Path("consumed").unlink(missing_ok=True)
            Path("fault").write_text("hold")
            t_race0 = time.monotonic()
            seq_log = []
            overlap_snapshot = {}
            first_name = "chrome_browser" if gen_idx == 0 else "mcp_token"
            second_name = "mcp_token" if gen_idx == 0 else "chrome_browser"

            def dt_s():
                return round(time.monotonic() - t_race0, 3)

            def do_chrome_browser(g=gen_idx):
                return chrome_fetch_private(f"gen{g}", 3)

            def do_mcp_refresh(refresh_tok=rt):
                return public_req(
                    "mcp",
                    "POST",
                    "/.pomerium/mcp/token",
                    body=urllib.parse.urlencode(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": refresh_tok,
                            "client_id": client_id,
                        }
                    ),
                    extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
                )

            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as exec_pool:
                    seq_log.append(("1_start_first", first_name, dt_s()))
                    if gen_idx == 0:
                        f_browser = exec_pool.submit(do_chrome_browser)
                    else:
                        f_mcp = exec_pool.submit(do_mcp_refresh)

                    # Step 2: Require intended first caller forwarded to Envoy AND Keycloak response held
                    # before the second caller is even started.
                    with lock:
                        if gen_idx == 0:
                            ok_first = overlap_cond.wait_for(
                                lambda: kc_refresh_held and len(inflight_browser_replicas) >= 1,
                                timeout=8.0,
                            )
                            first_state = {
                                "kc_refresh_held": bool(kc_refresh_held),
                                "browser_forwarded_replicas": list(inflight_browser_replicas),
                                "mcp_forwarded_replicas": list(inflight_mcp_token_replicas),
                            }
                        else:
                            ok_first = overlap_cond.wait_for(
                                lambda: kc_refresh_held and len(inflight_mcp_token_replicas) >= 1,
                                timeout=8.0,
                            )
                            first_state = {
                                "kc_refresh_held": bool(kc_refresh_held),
                                "browser_forwarded_replicas": list(inflight_browser_replicas),
                                "mcp_forwarded_replicas": list(inflight_mcp_token_replicas),
                            }
                    if not ok_first:
                        raise AssertionError(
                            f"gen={gen_idx} first caller ({first_name}) did not reach held Keycloak refresh: {first_state}"
                        )
                    if gen_idx == 0 and first_state["mcp_forwarded_replicas"]:
                        raise AssertionError(f"gen=0 second caller already active before launch: {first_state}")
                    if gen_idx == 1 and first_state["browser_forwarded_replicas"]:
                        raise AssertionError(f"gen=1 second caller already active before launch: {first_state}")
                    seq_log.append(("2_first_kc_held", first_name, dt_s(), first_state))

                    # Step 3: Launch the second caller ONLY after first caller's Keycloak response is held.
                    seq_log.append(("3_start_second", second_name, dt_s()))
                    if gen_idx == 0:
                        f_mcp = exec_pool.submit(do_mcp_refresh)
                    else:
                        f_browser = exec_pool.submit(do_chrome_browser)

                    # Step 4: Require second caller forwarded to Envoy while Keycloak response is STILL held.
                    with lock:
                        ok_both = overlap_cond.wait_for(
                            lambda: kc_refresh_held
                            and len(inflight_browser_replicas) >= 1
                            and len(inflight_mcp_token_replicas) >= 1,
                            timeout=8.0,
                        )
                        overlap_snapshot.update(
                            {
                                "first_caller": first_name,
                                "kc_refresh_held": bool(kc_refresh_held),
                                "browser_forwarded_to_envoy": list(inflight_browser_replicas),
                                "mcp_forwarded_to_envoy": list(inflight_mcp_token_replicas),
                            }
                        )
                    if not ok_both:
                        raise AssertionError(
                            f"gen={gen_idx} second caller ({second_name}) was not forwarded to Envoy while "
                            f"first caller's Keycloak response was held: {overlap_snapshot} seq={seq_log}"
                        )
                    seq_log.append(("4_both_forwarded_while_kc_held", second_name, dt_s(), dict(overlap_snapshot)))

                    # Step 5: Release the held Keycloak response only after both paths are forwarded to Envoy.
                    seq_log.append(("5_release_kc_response", dt_s()))
                    Path("consumed").unlink(missing_ok=True)

                    b_results = f_browser.result()
                    m_st, m_rep, _, m_body = f_mcp.result()
            finally:
                Path("consumed").unlink(missing_ok=True)
                Path("fault").unlink(missing_ok=True)

            attempts = count(marker, "refresh-request")
            accept = count(marker, "keycloak refresh_token 200")
            infos = count(marker, "userinfo ")
            assert len(attempts) == 1 and len(accept) == 1, (attempts, accept)
            assert not infos, infos
            prev_rt_dig = prior[7]
            new_kc_rt_dig = accept[0].split()[7]
            assert attempts[0].split()[2] == prev_rt_dig != new_kc_rt_dig, (
                "incorrect token rotation"
            )
            prior = accept[0].split()
            after = prior[5]
            assert after != initial
            assert len(b_results) == 3 and all(st_b == 200 and body_b == "upstream " + after for st_b, _, body_b in b_results), b_results
            assert m_st == 200, (m_st, m_rep, m_body[:200])
            m_tok = json.loads(m_body)
            new_at, new_rt = m_tok["access_token"], m_tok["refresh_token"]
            assert new_rt != rt

            # Verify rotated MCP access token reaches upstream with the new Keycloak
            # token across all replicas through the non-sticky public TLS LB.
            post_mcp = [
                public_req("mcp", "GET", "/private", extra_headers={"Authorization": "Bearer " + new_at})
                for _ in range(3)
            ]
            assert all(r[0] == 200 and r[3] == "upstream " + after for r in post_mcp), [
                (r[0], r[1], r[3][:40]) for r in post_mcp
            ]
            browser_reps = [r[1] for r in b_results]
            post_mcp_reps = [r[1] for r in post_mcp]
            race_reps = set(browser_reps) | {m_rep}
            assert race_reps == EXPECTED_REPLICAS, (race_reps, EXPECTED_REPLICAS)
            assert set(post_mcp_reps) == EXPECTED_REPLICAS, (post_mcp_reps, EXPECTED_REPLICAS)
            req_wire, bg_crl = summarize_wire(bmark, req_mark)
            print(
                f"browser-mcp ({topology}) gen={gen_idx} (first={first_name}): "
                f"sequence={seq_log}\n"
                f"  chrome_browser_upstream=3/3 200 (replicas={browser_reps}), "
                f"mcp_token_refresh=200 (replica={m_rep}), "
                f"mcp_upstream=3/3 200 (replicas={post_mcp_reps}), "
                f"keycloak_wire={{refresh_POSTs={len(attempts)}, refresh_200={len(accept)}, userinfo={len(infos)}, "
                f"access={initial}->{after}, refresh={prev_rt_dig}->{new_kc_rt_dig}}}, "
                f"bucket_wire={{req={req_wire}, bg_crl_reads={bg_crl}, throttled_429={len(limits)}}}",
                flush=True,
            )
            initial = after
            rt = new_rt

        # Verify RFC 9700 s4.14 replay of the initial spent MCP refresh token
        # fails and revokes the descendant family through the public TLS LB.
        rep_st, rep_replica, _, rep_body = public_req(
            "mcp",
            "POST",
            "/.pomerium/mcp/token",
            body=urllib.parse.urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": spent_rt,
                    "client_id": client_id,
                }
            ),
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert rep_st == 400 and "invalid_grant" in rep_body, (rep_st, rep_replica, rep_body)
        desc_st, desc_replica, _, desc_body = public_req(
            "mcp",
            "POST",
            "/.pomerium/mcp/token",
            body=urllib.parse.urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": rt,
                    "client_id": client_id,
                }
            ),
            extra_headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert desc_st == 400 and "invalid_grant" in desc_body, (desc_st, desc_replica, desc_body)
        print(
            f"browser-mcp ({topology}) RFC 9700 s4.14 replay detection OK: "
            f"spent_rt=400 (replica={rep_replica}), descendant_rt=400 (replica={desc_replica})",
            flush=True,
        )
        return

    if scenario == "large-claims":
        parts = cookie.split("=", 1)[1].split(".")
        fields = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        print(
            "large-claims cookie bytes",
            len(cookie),
            "flags",
            set_cookie_hdr.split(";", 1)[1].strip() if ";" in set_cookie_hdr else "",
            flush=True,
        )
        assert len(cookie) < 700, f"handle grew too large with 60 groups: {len(cookie)} B"
        assert "HttpOnly" in set_cookie_hdr and "Secure" in set_cookie_hdr
        assert not {"groups", "refresh_token", "oauth_token", "access_token"}.intersection(fields)
        assert [hit(n) for n in range(3)] == [(200, "upstream " + initial)] * 3
        return

    if scenario == "identity-only":
        # Wait past the 15s Keycloak access_token lifespan on a route that needs
        # only a bounded identity assertion: must stay 200 with ZERO OAuth refreshes.
        start_time = float(auth[0].split()[0])
        marker = len(events)
        time.sleep(max(0, start_time + 16.5 - time.time()))
        res = burst(9, host_prefix="idonly")
        print("identity-only after access_token expiry", dict(res), "refreshes", len(count(marker, "refresh-request")), flush=True)
        assert res == {(200, "idonly-ok"): 9}, res
        assert not count(marker, "refresh-request"), "identity-only route must not refresh unrelated OAuth token"
        return

    if scenario == "ha":
        parts = cookie.split("=", 1)[1].split(".")
        fields = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        print("signed handle fields", sorted(fields))
        assert {
            "jti",
            "sub",
            "idp_id",
            "databroker_server_version",
            "databroker_record_version",
        } <= fields.keys()
        assert fields["databroker_record_version"] == 1
        assert not {
            "groups",
            "refresh_token",
            "oauth_token",
            "access_token",
        }.intersection(fields)
        pinned = None
        hits = [hit(n) for n in range(3)]
        print("first three direct GETs", hits, "cookie bytes", len(cookie), flush=True)
        assert hits == [(200, "upstream " + initial)] * 3
        before = len(bucket_requests)
        assert hit(1) == hits[1]
        reads = bucket_requests[before:]
        req_driven = [u for _, u in reads if "/revocations/" not in u]
        bg_calls = [u for _, u in reads if "/revocations/" in u]
        print(
            "warm request bucket calls: request-driven",
            len(req_driven),
            "background(/revocations/)",
            len(bg_calls),
            flush=True,
        )
        assert len(req_driven) == 0, req_driven

        # Verify `pomerium inspect -o json` over the 0600 Unix socket on replica 1.
        insp_mode = os.stat(inspect_sock_path(1)).st_mode & 0o777
        assert insp_mode == 0o600, oct(insp_mode)
        insp_raw = run(str(B / "pomerium"), "inspect", "--socket", inspect_sock_path(1), "-o", "json")
        assert shared not in insp_raw and cookie_secret not in insp_raw
        insp = json.loads(insp_raw)
        assert insp["revocations"]["initialized"] is True
        assert insp["session_cache"]["warm_hits"] >= 1
        print("live inspect replica-1", {"config_hash": insp["config_hash"], "rev_rev": insp["revocations"]["revision"], "warm_hits": insp["session_cache"]["warm_hits"]}, flush=True)

        for i in range(3):
            stop(i, kill=True)
        for i in range(3):
            start(i)
        cold = [hit(n) for n in range(3)]
        print("same cookie, all SQLite projections replaced", cold, flush=True)
        assert cold == hits

        before_logout = len(session_commits)
        pinned = 2
        browser(
            "run-code",
            f'async page=>{{await page.goto("https://app.localhost.pomerium.io:{P}/.pomerium/sign_out")}}',
        )
        pinned = None
        assert len(session_commits) > before_logout
        started = session_commits[-1]
        until = started + 5
        last_permit = None
        cleared_cookie = False
        while True:
            samples = [hit_raw(n) for n in range(3)]
            deny = [s[0] for s in samples]
            for st, _, scs in samples:
                if st in (302, 401, 403) and any("_pomerium=;" in sc or "Max-Age=0" in sc or "expires=Thu, 01 Jan 1970" in sc for sc in scs):
                    cleared_cookie = True
            if 200 in deny:
                last_permit = round(time.monotonic() - started, 3)
                assert last_permit < 4.1
            if (
                all(status in (302, 401, 403) for status in deny)
                or time.monotonic() >= until
            ):
                break
            time.sleep(0.1)
        print(
            "logout on 3, previous handle",
            deny,
            "cleared_cookie_on_403",
            cleared_cookie,
            "last observed permit (s)",
            last_permit,
            "all denied after commit (s)",
            round(time.monotonic() - started, 3),
            flush=True,
        )
        assert all(status in (302, 401, 403) for status in deny)
        assert cleared_cookie, "confirmed invalid session 403 must clear the session handle cookie"
        return

    result = burst(6)
    assert result == {(200, "upstream " + initial): 6}, result
    if scenario == "partition":
        check_partition(initial)
        return
    if scenario == "backchannel":
        browser(
            "run-code",
            f"""async page => {{
    await page.goto("http://127.0.0.1:{config["proxy"]}/realms/pomerium-e2e/protocol/openid-connect/logout")
    await page.locator("#kc-logout").click()
  }}""",
        )
        for _ in range(50):
            if count(auth_start, "backchannel"):
                break
            time.sleep(0.1)
        assert count(auth_start, "backchannel 200"), (
            "No signed Keycloak logout accepted"
        )
        time.sleep(1.25)
        blocked = burst(9)
        print("after issuer logout", dict(blocked), flush=True)
        assert all(k[0] in (302, 401, 403) and k[1] == "-" for k in blocked) and sum(blocked.values()) == 9, blocked
        return
    if scenario == "postcommit":
        marker = len(events)
        time.sleep(max(0, float(auth[0].split()[0]) + POSTCOMMIT_OFFSET - time.time()))
        Path("kill-on-commit").touch()
        trigger = hit(0)
        # Early refresh runs in the background while the current access token is
        # still valid; wait (bounded 10s) for the background commit to kill pod 0.
        commit_deadline = time.monotonic() + 10.0
        while time.monotonic() < commit_deadline:
            if Path("committed").is_file() and processes[0].poll() is not None:
                break
            time.sleep(0.05)
        assert Path("committed").is_file() and processes[0].poll() is not None, (
            f"writer did not commit and die within 10s: trigger={trigger} committed={Path('committed').is_file()} poll={processes[0].poll()}"
        )
        Path("committed").unlink()
        restart(2)
        after = hit(2)
        rotated = count(marker, "keycloak refresh_token 200")
        print(
            "writer killed after bucket commit before response, fresh replica 3",
            after,
            "trigger",
            trigger,
            "rotations",
            len(rotated),
            flush=True,
        )
        assert len(rotated) == len(count(marker, "refresh-request")) == 1
        assert after == (200, "upstream " + rotated[0].split()[5])
        start(0)
        return
    if scenario == "presend":
        # Item 2: When the refresh request clearly did not reach the IdP
        # (pre-send TCP dial refusal before WroteHeaders), keep the session
        # alive while AT is unexpired and retry the exact same refresh token
        # once connectivity returns (0 re-login, 1 total Keycloak POST, 2 attempt
        # objects in storage: 1 refused + 1 succeeded retry).
        prior = auth[0].split()
        start_time = float(prior[0])
        marker = len(events)
        time.sleep(max(0, start_time + REFRESH_DUE_OFFSET - time.time()))
        assert not count(marker, "refresh-request"), "unexpected background refresh"
        pre_counts = store_object_counts()
        pre_grants = set(read_grant_records().keys())
        pause_kc_proxy()
        observed_refusal = False
        refusal_grant = None
        try:
            during = hit(0)
            # Hold the proxy down until the background refresh actually creates
            # attempt #1 and persists the OutcomeNotSent grant with RetryEpoch > 0.
            refusal_deadline = time.monotonic() + 8.0
            while time.monotonic() < refusal_deadline:
                cur_counts = store_object_counts()
                if cur_counts["attempts"] > pre_counts["attempts"]:
                    for gk, gdoc in read_grant_records().items():
                        if gk not in pre_grants and gdoc.get("retry_epoch", 0) > 0:
                            observed_refusal = True
                            refusal_grant = (gk, gdoc.get("status"), gdoc.get("retry_epoch"))
                            break
                if observed_refusal:
                    break
                time.sleep(0.05)
            posts_during = count(marker, "refresh-request")
        finally:
            resume_kc_proxy()
        assert observed_refusal, (
            f"background refresh never recorded pre-send refusal with RetryEpoch > 0 while proxy was down: "
            f"before={dict(pre_counts)} after={dict(store_object_counts())}"
        )
        assert len(posts_during) == 0, f"pre-send failure unexpectedly reached IdP: {posts_during}"
        assert during == (200, "upstream " + initial), (
            f"pre-send failure before AT expiry must keep session alive: {during}"
        )
        # Wait past GrantOwner's 2s shared NotSentBackoff cooldown (and GCS 1/s
        # per-key window on the grant object) before triggering the retry.
        time.sleep(2.2)
        _ = burst(100)
        attempts, accept = wait_for_exchange(marker, timeout=10.0)
        assert len(attempts) == len(accept) == 1, (attempts, accept)
        assert attempts[0].split()[2] == prior[7] != accept[0].split()[7], "must retry exact same RT0"
        after = accept[0].split()[5]
        assert after != initial
        wait_for_upstream_token(after, timeout=10.0)
        recovered = burst(100)
        post_counts = store_object_counts()
        print(
            f"presend ({topology}): during_refusal={during} refusal_grant={refusal_grant} posts_during={len(posts_during)} "
            f"attempts={pre_counts['attempts']}->{post_counts['attempts']} "
            f"after_recovery={dict(recovered)} total_POSTs={len(attempts)} rotations={len(accept)}",
            flush=True,
        )
        assert recovered == {(200, "upstream " + after): 100}, recovered
        assert post_counts["attempts"] == pre_counts["attempts"] + 2, (
            f"expected 2 attempt objects (1 refused + 1 retry), got {dict(pre_counts)} -> {dict(post_counts)}"
        )
        if topology == "standalone":
            stop(0, kill=True)
            start(0)
        else:
            restart(1)
        cold = burst(9)
        assert cold == {(200, "upstream " + after): 9}, cold
        assert len(count(marker, "refresh-request")) == 1
        return
    assert scenario in (
        "success",
        "expired",
        "503",
        "drop",
        "timeout",
        "crash",
        "bad-id",
    )
    happy = scenario in ("success", "expired")
    prior = auth[0].split()
    for iteration in range(2 if scenario == "success" else 1):
        start_time = float(prior[0])
        marker = len(events)
        time.sleep(
            max(0, start_time + (EXPIRED_OFFSET if scenario == "expired" else REFRESH_DUE_OFFSET) - time.time())
        )
        assert not count(marker, "refresh-request"), "unexpected background refresh"
        pre_fault_grants = set(read_grant_records().keys()) if not happy else set()
        crash_gap_samples = []
        if scenario == "crash":
            Path("fault").write_text("hold")
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                winner = pool.submit(hit, 0)
                for _ in range(200):
                    if Path("consumed").exists():
                        break
                    time.sleep(0.05)
                assert Path("consumed").exists(), "Keycloak never consumed the token"
                stop(0, True)
                Path("consumed").unlink()
                _ = winner.result()
            # 1. Pre-expiry burst on surviving live replicas (proving 100%
            #    availability before expiry and starting background takeover).
            if REPLICA_COUNT > 1:
                result = burst(100, replicas=[1, 2])
            else:
                start(0)
                result = burst(100)

            # 2. Measure the gap between the pre-expiry burst and settled
            #    GrantUncertain on surviving replicas, including requests
            #    started just before expiry, at expiry, just after expiry,
            #    and mid-takeover while takeover is still pending.
            def is_uncertain_settled():
                return any(
                    gk not in pre_fault_grants and gdoc.get("status") == "uncertain"
                    for gk, gdoc in read_grant_records().items()
                )

            def run_gap_probe(label, rep_idx):
                tag = f"crash_gap_{label}_r{rep_idx + 1}"
                t0 = time.time()
                age = round(t0 - start_time, 3)
                settled_before = is_uncertain_settled()
                st, body, _ = hit_raw(rep_idx, timeout=15, path=f"/private?tag={tag}")
                lat = round(time.time() - t0, 3)
                with lock:
                    delivered = any(tag in p for _, p in upstream_hits)
                posts_now = len(count(marker, "refresh-request"))
                return {
                    "label": label,
                    "replica": rep_idx + 1,
                    "started_age_s": age,
                    "grant_settled_before": settled_before,
                    "status": st,
                    "latency_s": lat,
                    "upstream_delivered": delivered,
                    "is_timeout": st == -1,
                    "is_503": st == 503,
                    "keycloak_posts": posts_now,
                }

            gap_reps = [1, 2] if REPLICA_COUNT > 1 else [0]
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as gap_pool:
                gap_futures = []
                # Probe A: just before AT expiry (t = TTL - 0.7s) while takeover pending.
                time.sleep(max(0.0, start_time + FAULT_TTL - 0.7 - time.time()))
                for rep_idx in gap_reps:
                    gap_futures.append(gap_pool.submit(run_gap_probe, "pre_expiry", rep_idx))
                # Probe B: right AT AT expiry (t = TTL + 0.05s) while takeover pending.
                time.sleep(max(0.0, start_time + FAULT_TTL + 0.05 - time.time()))
                for rep_idx in gap_reps:
                    gap_futures.append(gap_pool.submit(run_gap_probe, "at_expiry", rep_idx))
                # Probe C: just AFTER AT expiry (t = TTL + 0.55s) while takeover pending.
                time.sleep(max(0.0, start_time + FAULT_TTL + 0.55 - time.time()))
                for rep_idx in gap_reps:
                    gap_futures.append(gap_pool.submit(run_gap_probe, "just_after_expiry", rep_idx))
                # Bring pod 0 back in parallel once at/just-after-expiry probes are launched.
                if REPLICA_COUNT > 1:
                    pod0_fut = gap_pool.submit(start, 0)
                # Probe D: mid-takeover (t = TTL + 11.0s, after first 10s Envoy timeout wave).
                time.sleep(max(0.0, start_time + FAULT_TTL + 11.0 - time.time()))
                for rep_idx in gap_reps:
                    gap_futures.append(gap_pool.submit(run_gap_probe, "mid_takeover", rep_idx))
                if REPLICA_COUNT > 1:
                    pod0_fut.result()
                crash_gap_samples = [f.result() for f in gap_futures]

            post_exp_gap = [
                s for s in crash_gap_samples
                if s["started_age_s"] >= FAULT_TTL and not s["grant_settled_before"]
            ]
            gap_statuses = collections.Counter(s["status"] for s in post_exp_gap)
            gap_timeouts = sum(1 for s in post_exp_gap if s["is_timeout"])
            gap_503s = sum(1 for s in post_exp_gap if s["is_503"])
            gap_delivered = sum(1 for s in post_exp_gap if s["upstream_delivered"])
            gap_lats = sorted(s["latency_s"] for s in post_exp_gap)
            print(
                f"crash ({topology}) gap measurement (at/after expiry while takeover pending):\n"
                f"  samples={crash_gap_samples}\n"
                f"  post_expiry_pending_summary={{'count': {len(post_exp_gap)}, 'statuses': {dict(gap_statuses)}, "
                f"'timeouts': {gap_timeouts}, 'status_503': {gap_503s}, 'upstream_delivered': {gap_delivered}, "
                f"'latency_min_p50_max_s': {[gap_lats[0], gap_lats[len(gap_lats)//2], gap_lats[-1]] if gap_lats else []}, "
                f"'keycloak_posts_max': {max((s['keycloak_posts'] for s in crash_gap_samples), default=0)}}}",
                flush=True,
            )
            # Recovery may already have finished. Check each survivor either way.
            expired = [s for s in crash_gap_samples if s["started_age_s"] >= FAULT_TTL]
            assert len(expired) >= 3 * len(gap_reps), expired
            assert not any(s["upstream_delivered"] for s in expired), expired
            assert all(s["status"] in (302, 401) for s in expired), expired
        else:
            if not happy:
                Path("fault").write_text(scenario)
            result = burst(100)
        attempts, accept = wait_for_exchange(marker, timeout=10.0)
        infos = count(marker, "userinfo ")
        if happy:
            assert not infos, infos
        print(
            scenario,
            iteration,
            "100 requests",
            dict(result),
            "POSTs",
            len(attempts),
            "rotations",
            len(accept),
            "userinfo",
            len(infos),
            flush=True,
        )
        assert len(attempts) == len(accept) == 1, (attempts, accept)
        assert attempts[0].split()[2] == prior[7] != accept[0].split()[7], (
            "incorrect token rotation"
        )
        prior = accept[0].split()
        if happy:
            after = prior[5]
            assert after != initial
            if scenario == "expired":
                assert result == {(200, "upstream " + after): 100}, result
            else:
                # Early refresh runs in the background while initial AT is valid;
                # every request in the trigger burst must succeed (200) on either
                # initial or after, then once committed all 100 post-rotation
                # requests must carry the rotated token with still 1 total POST.
                assert sum(result.values()) == 100 and all(
                    k in ((200, "upstream " + initial), (200, "upstream " + after))
                    for k in result
                ), result
                wait_for_upstream_token(after, timeout=10.0)
                post_burst = burst(100)
                assert post_burst == {(200, "upstream " + after): 100}, post_burst
                assert len(count(marker, "refresh-request")) == 1
            initial = after
            assert "upstream " + after in browser(
                "run-code",
                'async page=>{await page.reload();return await page.locator("body").innerText()}',
            )
        else:
            # Item 2 unknown-outcome rule: never resend RT0; allow requests to
            # continue on the still-unexpired access token (initial), then ask
            # for a new sign-in once the original access token expires.
            if scenario in ("503", "drop", "bad-id", "crash"):
                assert result.get((200, "upstream " + initial), 0) > 0, (
                    f"{scenario} should let user continue until AT expires: {dict(result)}"
                )
            # Never serve the unverified rotated token; every request must get a
            # real response (no -1 / 503): either the valid original AT (200) or
            # confirmed re-auth after AT expiry.
            assert all(
                k == (200, "upstream " + initial) or k[0] in (302, 401, 403)
                for k in result
            ), result
            # Verify the actual decrypted grant record reaches status=uncertain
            # before replacing replica 2 (covers 30s AttemptTTL on timeout and
            # 35s takeoverTimeout on crash; immediate on 503/drop/bad-id).
            uncertain_grant = None
            t_deadline = time.monotonic() + (50.0 if scenario == "crash" else 40.0 if scenario == "timeout" else 10.0)
            while time.monotonic() < t_deadline:
                for gk, gdoc in read_grant_records().items():
                    if gk not in pre_fault_grants and gdoc.get("status") == "uncertain":
                        uncertain_grant = (gk, gdoc.get("status"), gdoc.get("status_reason"))
                        break
                if uncertain_grant is not None:
                    break
                time.sleep(0.25)
            assert uncertain_grant is not None, (
                f"{scenario} fault did not persist a GrantUncertain record within deadline; grants={read_grant_records()}"
            )
            settled_age = round(time.time() - start_time, 3)
            print(f"{scenario} grant status verified at token age +{settled_age}s: {uncertain_grant}", flush=True)
            time.sleep(max(0, start_time + AFTER_EXPIRY_OFFSET - time.time()))
        if topology == "standalone":
            assert standalone_db_path().exists() and standalone_db_path().stat().st_size > 0
            stop(0, kill=True)
            start(0)
            restart_desc = "reopened original WAL"
        else:
            restart(1)
            restart_desc = "replaced replica 2"
        cold = burst(9)
        print(
            scenario,
            iteration,
            f"cold ({restart_desc})",
            dict(cold),
            "total_POSTs",
            len(count(marker, "refresh-request")),
            flush=True,
        )
        if happy:
            assert cold == {(200, "upstream " + initial): 9}, cold
        else:
            assert all(k[0] in (302, 401) for k in cold), cold
        assert len(count(marker, "refresh-request")) == 1
    if happy:
        browser(
            "run-code",
            f'async page=>{{await page.goto("https://app.localhost.pomerium.io:{P}/.pomerium/sign_out")}}',
        )
        time.sleep(4.2)
        revoked = burst(9)
        assert all(k[0] in (302, 401, 403) for k in revoked), revoked
        print("old cookie after logout", dict(revoked), flush=True)


def check_store():
    non_refresh = ("partition", "backchannel", "ha", "large-claims", "identity-only", "signout-30s-default")
    two_rotations = ("success", "browser-mcp")
    two_attempts = ("success", "browser-mcp", "presend")
    expected_attempts = recovery_rotations + sum(
        6 if s == "delegated-upstreams" else (2 if s in two_attempts else 1)
        for s in scenarios
        if s not in non_refresh
    )
    # Explicit logout fences a first refresh, even if no grant existed.
    expected_grants = scenarios.count("signout-30s-default") + recovery_rotations + sum(
        6 if s == "delegated-upstreams" else (2 if s == "mcp-lifetime" else 1)
        for s in scenarios
        if s not in non_refresh
    )
    expected_sessions = sum(
        (2 if topology == "standalone" else 3) if s == "mcp-lifetime" else (2 if s == "delegated-upstreams" else 1)
        for s in scenarios
    )

    if topology == "standalone":
        con = sqlite3.connect(f"file:{standalone_db_path()}?mode=ro", uri=True, timeout=5.0)
        try:
            rows = con.execute("SELECT key FROM state_objects").fetchall()
        finally:
            con.close()
        objects = collections.Counter(k.split("/")[0] for (k,) in rows)
        assert objects["attempts"] == expected_attempts and objects["grants"] == expected_grants, (
            objects,
            expected_attempts,
            expected_grants,
        )
        assert objects["sessions"] == expected_sessions and objects["revocations"] == 1, objects
        print("standalone SQLite WAL store", dict(objects), flush=True)
        return

    query = (
        endpoint(config["gs"]) + "/storage/v1/b/" + config["bucket"] + "/o?prefix=e2e/"
    )
    with urllib.request.urlopen(query, timeout=6) as response:
        objects = collections.Counter(
            o["name"].split("/")[1] for o in json.load(response).get("items", [])
        )
    assert objects["attempts"] == expected_attempts and objects["grants"] == expected_grants, (
        objects,
        expected_attempts,
        expected_grants,
    )
    assert objects["sessions"] == expected_sessions and objects["revocations"] == 1, objects
    assert len(last_grant_write) == objects["grants"], (
        "GCS rate check did not observe every grant"
    )
    print(
        "emulated bucket",
        dict(objects),
        "throttled overwrites",
        len(limits),
        flush=True,
    )


def check_no_legacy_databroker():
    H.check_no_legacy_databroker(B, config["prefix"], count=REPLICA_COUNT)


def on_exit(*args):
    raise KeyboardInterrupt


signal.signal(signal.SIGTERM, on_exit)
with tempfile.TemporaryDirectory(prefix=config["prefix"] + "-") as tmp:
    B = Path(tmp).resolve()
    os.chdir(B)
    H.verify_embedded_envoy(repo)
    subprocess.run(
        ["go", "build", "-o", B / "pomerium", "./cmd/pomerium"], cwd=repo, check=True
    )
    H.generate_wildcard_cert()
    try:
        provision()
        listen()
        subprocess.run(
            ["go", "build", "-o", B / "migrate", "./cmd/pomerium-migrate"],
            cwd=repo,
            check=True,
        )
        init_env = dict(
            os.environ,
            SHARED_SECRET=shared,
            STATE_STORAGE_DSN=state_dsn(),
        )
        if topology == "ha":
            init_env["STATE_STORAGE_PREFIX"] = "e2e"
            init_env["STORAGE_EMULATOR_HOST"] = f"127.0.0.1:{rate_port}"
        subprocess.run(
            [B / "migrate", "init-state"],
            env=init_env,
            check=True,
        )
        for i in range(REPLICA_COUNT):
            start(i)
        try:
            open_browser()
            for scenario in scenarios:
                before = len(events)
                perform(scenario)
                print(
                    "refresh HTTP requests by scenario",
                    scenario,
                    len(count(before, "refresh-request")),
                )
                print("PASS", scenario, flush=True)
            check_store()
            check_no_legacy_databroker()
            preflight_429 = [x for x in limits if "_preflight/" in str(x[0])]
            user_429 = [x for x in limits if "_preflight/" not in str(x[0])]
            assert not limits, f"429 rate-limit replies observed: preflight_429={len(preflight_429)} user_429={len(user_429)} details={limits}"
            if scenarios == ["crash"]:
                # Fresh sign-in on the same Chrome tab, cookies kept, after the cold
                # redirects and store checks: a new authorization code must reach the upstream.
                old_codes = [e.split()[5] for e in count(0, "keycloak authorization_code 200")]
                refresh_before = len(count(0, "refresh-request"))
                mark = len(events)
                Path("resignin.js").write_text(
                    f"""async (page) => {{
 const hops = []
 page.on("framenavigated", f => {{ if (f === page.mainFrame()) hops.push(new URL(f.url()).host + new URL(f.url()).pathname) }})
 await page.goto("https://app.localhost.pomerium.io:{P}/private")
 const user = page.getByRole("textbox", {{name: "Username or email"}})
 let form = false
 if (await user.isVisible({{timeout: 3000}}).catch(() => false)) {{
  form = true
  await user.fill({json.dumps(config["user"])})
  await page.getByRole("textbox", {{name: "Password"}}).fill({json.dumps(config["pw"])})
  await page.getByRole("button", {{name: "Sign In"}}).click()
 }}
 await page.waitForURL("https://app.localhost.pomerium.io:{P}/private", {{timeout: 15000}})
 const text = await page.locator("body").innerText()
 return JSON.stringify({{text, form, hops}})
}}"""
                )
                out = browser("run-code", "--filename", "resignin.js")
                m = re.search(r"### Result\s*\n(.*)", out, re.S)
                assert m
                res = json.loads(m.group(1).strip())
                if isinstance(res, str):
                    res = json.loads(res)
                new_codes = count(mark, "keycloak authorization_code 200")
                print(
                    "resignin after crash: login_form", res["form"],
                    "navigations", len(res["hops"]), res["hops"],
                    "new_authorization_codes", len(new_codes),
                    "refresh_requests_total", len(count(0, "refresh-request")),
                    flush=True,
                )
                assert len(new_codes) == 1
                new_token = new_codes[0].split()[5]
                assert new_token not in old_codes and res["text"].strip() == "upstream " + new_token
                assert len(res["hops"]) <= 8, f"redirect loop suspected: {res['hops']}"
                assert len(count(0, "refresh-request")) == refresh_before, "fresh sign-in must not resend the refresh token"
                print("PASS resignin-after-crash", flush=True)
        except Exception:
            print(
                "edge results",
                [
                    (x.split()[2], x.split()[3], x.split()[-1])
                    for x in events
                    if " edge " in x
                ][-15:],
                flush=True,
            )
            raise
        finally:
            browser("close")
    finally:
        if sys.exc_info()[0]:
            H.dump_pod_errors(B, processes, tail_lines=100)
        H.cleanup_replicas(processes, config["repls"], config["prefix"])
        for server in servers:
            server.shutdown()
            server.server_close()
        clean()
        os.chdir(repo)
