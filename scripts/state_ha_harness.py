#!/usr/bin/env python3
"""Shared local test infrastructure for Pomerium stateful HA E2E harnesses.

Provides Docker container lifecycle (Keycloak + GCS Testbench), wildcard TLS
certificate generation, rate-limited GCS proxy, Pomerium+Envoy replica
start/stop with child-PID Envoy reaping, DataBroker-OFF inspection guard, and
standalone playwright-cli helpers.
"""

import base64
import hashlib
import http.client
import http.server
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

GCS_TESTBENCH_IMAGE = (
    "gcr.io/cloud-devrel-public-resources/storage-testbench:v0.67.0"
    "@sha256:06729d407e8bba055798707dccfffd1f792ea818937954c56a776811116ede5c"
)
KEYCLOAK_IMAGE = (
    "quay.io/keycloak/keycloak:26.5.2"
    "@sha256:fb31a59deb46f746f2aaa25adc5da39ceccac4fd22d36a519562b0bf02e8df20"
)

FORBIDDEN_DATABROKER_MARKERS = (
    "enabled databroker service",
    "FORBIDDEN legacy databroker RPC",
    "databroker-config",
    "service registry reporter",
    "databroker.cluster",
    "databroker.sync.initial",
    "storage.backend",
    '"grpc.service":"databroker.',
    '"grpc.service":"registry.',
)


class PortPool:
    def __init__(self):
        self._used = set()

    def next(self):
        while True:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                p = s.getsockname()[1]
                if p not in self._used:
                    self._used.add(p)
                    return p


def endpoint(p):
    return f"http://127.0.0.1:{p}"


def digest(t):
    return hashlib.sha256(t.encode()).hexdigest()[:10]


def random_b64_key():
    return base64.b64encode(os.urandom(32)).decode()


def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def verify_embedded_envoy(repo):
    """Fail fast if the embedded Envoy binary or its .lock does not match go.mod."""
    repo = Path(repo)
    goos = run("go", "env", "GOOS")
    goarch = run("go", "env", "GOARCH")
    go_mod = (repo / "go.mod").read_text()
    m = re.search(r"github\.com/pomerium/envoy-custom\s+\S+[.-](\d{14}-[0-9a-f]+)", go_mod)
    if not m:
        raise RuntimeError("could not find github.com/pomerium/envoy-custom version in go.mod")
    want_ver = m.group(1)
    files_dir = repo / "pkg" / "envoy" / "files"
    bin_path = files_dir / f"envoy-{goos}-{goarch}"
    lock_path = files_dir / f"envoy-{goos}-{goarch}.lock"
    if not bin_path.exists() or not lock_path.exists():
        raise RuntimeError(f"missing embedded Envoy binary or lock: {bin_path} / {lock_path}")
    lock_meta = json.loads(lock_path.read_text())
    got_ver = lock_meta.get("version", "")
    if got_ver != want_ver:
        raise RuntimeError(
            f"embedded Envoy version mismatch: {lock_path} has {got_ver!r}, go.mod requires {want_ver!r}"
        )
    want_size = int(lock_meta.get("size", 0))
    got_size = bin_path.stat().st_size
    if want_size and got_size != want_size:
        raise RuntimeError(
            f"embedded Envoy size mismatch: {bin_path} is {got_size} bytes, {lock_path} requires {want_size} bytes"
        )


def generate_wildcard_cert(cert_path="cert.pem", key_path="key.pem"):
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-x509",
            "-nodes",
            "-days",
            "1",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-subj",
            "/CN=*.localhost.pomerium.io",
            "-addext",
            "subjectAltName=DNS:*.localhost.pomerium.io",
        ],
        check=True,
        stderr=subprocess.DEVNULL,
    )


def launch_container(prefix, label_key, name, host_port, container_port, *docker_args):
    cname = prefix + "-" + name
    result = run(
        "docker",
        "run",
        "-d",
        "--rm",
        "--name",
        cname,
        "--label",
        f"{label_key}={prefix}",
        "-p",
        f"127.0.0.1:{host_port}:{container_port}",
        *docker_args,
    )
    print(cname, result[:12], flush=True)


def clean_containers(prefix, label_key):
    ids = run(
        "docker",
        "ps",
        "-q",
        "--no-trunc",
        "--filter",
        f"label={label_key}={prefix}",
    ).splitlines()
    if ids:
        run("docker", "stop", "-t", "3", *ids)


def provision_keycloak_only(prefix, label_key, kc_port, proxy_port, realm):
    Path("import").mkdir(exist_ok=True)
    Path("import/pomerium-e2e-realm.json").write_text(json.dumps(realm))
    os.chmod("import", 0o755)
    os.chmod("import/pomerium-e2e-realm.json", 0o644)
    launch_container(
        prefix,
        label_key,
        "keycloak",
        kc_port,
        8080,
        "--add-host=host.docker.internal:host-gateway",
        "-v",
        str(Path("import").resolve()) + ":/opt/keycloak/data/import:ro",
        "-e",
        "KC_HOSTNAME=" + endpoint(proxy_port),
        "-e",
        "KC_HTTP_ENABLED=true",
        "-e",
        "KC_HTTP_RELATIVE_PATH=/",
        "-e",
        "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
        "-e",
        "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
        KEYCLOAK_IMAGE,
        "start-dev",
        "--import-realm",
    )
    for _ in range(120):
        try:
            v = json.load(
                urllib.request.urlopen(
                    endpoint(kc_port)
                    + "/realms/pomerium-e2e/.well-known/openid-configuration",
                    timeout=1,
                )
            )
            print("issuer", v["issuer"], "token", v["token_endpoint"], flush=True)
            break
        except OSError:
            time.sleep(0.5)
    else:
        raise RuntimeError("Keycloak did not start")


def provision_gcs_and_keycloak(prefix, label_key, gs_port, kc_port, proxy_port, bucket, realm):
    launch_container(
        prefix,
        label_key,
        "gcs",
        gs_port,
        9000,
        "--platform",
        "linux/amd64",
        GCS_TESTBENCH_IMAGE,
    )
    for _ in range(40):
        try:
            urllib.request.urlopen(endpoint(gs_port) + "/", timeout=1).close()
            break
        except OSError:
            time.sleep(0.5)
    req = urllib.request.Request(
        endpoint(gs_port) + "/storage/v1/b?project=test-project",
        data=json.dumps({"name": bucket}).encode(),
        headers={"Content-Type": "application/json"},
    )
    print("bucket", json.load(urllib.request.urlopen(req, timeout=6))["name"], flush=True)
    provision_keycloak_only(prefix, label_key, kc_port, proxy_port, realm)


class QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    request_queue_size = 256
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def make_gcs_proxy_handler(
    gs_port,
    bucket_requests,
    session_commits,
    last_grant_write,
    limits,
    use_wall_time=False,
    on_session_commit=None,
    enforce_all_keys=False,
    bucket_ops=None,
):
    last_key_mutation = {}  # object_name (str) -> (monotonic_ts, generation_str)
    proxy_lock = threading.Lock()

    def extract_object_name(method, path_str, body_bytes):
        parsed = urllib.parse.urlsplit(path_str)
        qs = urllib.parse.parse_qs(parsed.query)
        if method == "POST" and "upload/" in parsed.path:
            if "name" in qs and qs["name"]:
                return qs["name"][0]
            m = re.search(rb'"name"\s*:\s*"([^"]+)"', body_bytes)
            if m:
                return m.group(1).decode(errors="ignore")
        # /storage/v1/b/<bucket>/o/<encoded_name>
        unq = urllib.parse.unquote(parsed.path)
        if "/o/" in unq:
            return unq.split("/o/", 1)[1]
        return ""

    class GCSProxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            headers = {
                k: v
                for k, v in self.headers.items()
                if k.lower()
                not in ("transfer-encoding", "connection", "host", "content-length")
            }
            if self.headers.get("Transfer-Encoding") == "chunked":
                data = bytearray()
                while size := int(self.rfile.readline().split(b";")[0], 16):
                    data.extend(self.rfile.read(size))
                    self.rfile.read(2)
                self.rfile.readline()
            else:
                data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            clean_path = urllib.parse.unquote(self.path).split("?")[0]
            bucket_requests.append((self.command, clean_path))
            obj_name = extract_object_name(self.command, self.path, bytes(data))
            parsed_url = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            if_gen = qs.get("ifGenerationMatch", [""])[0]

            grant = re.search(rb"e2e/grants/[0-9a-zA-Z./_-]+", data)
            now = time.monotonic()
            # Rate-limit check on grants (always) and on sessions/idle when enforce_all_keys=True.
            is_grant_overwrite = False
            is_key_rate_limited = False
            dt = 0.0
            with proxy_lock:
                is_grant_overwrite = bool(
                    self.command == "POST"
                    and "upload/" in self.path
                    and grant
                    and grant.group() in last_grant_write
                    and now - last_grant_write[grant.group()] < 1
                    and if_gen != "0"
                )
                if (
                    enforce_all_keys
                    and obj_name
                    and obj_name.startswith(("e2e/grants/", "e2e/sessions/", "e2e/idle/"))
                    and self.command in ("POST", "PUT", "DELETE")
                ):
                    prev = last_key_mutation.get(obj_name)
                    if prev is not None:
                        prev_ts, prev_gen = prev
                        # A racing CAS loser with a stale ifGenerationMatch gets 412
                        # from GCS rather than mutating the object; an overwrite or
                        # delete targeting the current generation (or unconditional)
                        # within 1s hits the GCS/R2 1-mutation/sec per-key limit.
                        targets_current = (not if_gen) or (if_gen == prev_gen)
                        if targets_current and if_gen != "0" and now - prev_ts < 1.0:
                            is_key_rate_limited = True
                if is_grant_overwrite or is_key_rate_limited:
                    dt = (
                        now - last_grant_write[grant.group()]
                        if is_grant_overwrite
                        else now - last_key_mutation[obj_name][0]
                    )
                    limits.append((obj_name or "grant", round(dt, 3)))
            if is_grant_overwrite or is_key_rate_limited:
                print(f"429 on {obj_name or 'grant'} at +{dt:.3f}s", flush=True)
                body = b'{"error":{"code":429,"message":"rate limit"}}'
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            conn = http.client.HTTPConnection("127.0.0.1", gs_port, timeout=12)
            try:
                conn.request(self.command, self.path, data or None, headers)
                res = conn.getresponse()
                out = res.read()
                committed_session = (
                    self.command == "POST"
                    and res.status in (200, 201)
                    and b"e2e/sessions/" in data
                )
                if committed_session:
                    session_commits.append(
                        time.time() if use_wall_time else time.monotonic()
                    )
                    if on_session_commit and on_session_commit():
                        return
                with proxy_lock:
                    if res.status == 429:
                        kind = "preflight" if "_preflight/" in (obj_name or self.path) else "user"
                        limits.append((f"{kind}:{obj_name or self.path}", 0.0))
                    if res.status in (200, 201, 204):
                        if grant and self.command == "POST":
                            last_grant_write[grant.group()] = time.monotonic()
                        if obj_name and self.command in ("POST", "PUT", "DELETE"):
                            gen = ""
                            if self.command in ("POST", "PUT") and out:
                                try:
                                    gen = str(json.loads(out).get("generation", ""))
                                except Exception:
                                    pass
                            last_key_mutation[obj_name] = (time.monotonic(), gen)
                    if bucket_ops is not None:
                        is_list = (
                            self.command == "GET"
                            and clean_path.endswith("/o")
                        )
                        prefix_q = qs.get("prefix", [""])[0]
                        bucket_ops.append(
                            {
                                "method": self.command,
                                "is_list": is_list,
                                "prefix": prefix_q,
                                "obj": obj_name,
                                "if_none_match": if_gen == "0",
                                "status": res.status,
                            }
                        )
                self.send_response(res.status)
                for k, v in res.getheaders():
                    if k.lower() not in (
                        "connection",
                        "transfer-encoding",
                        "server",
                        "date",
                    ):
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(out)
            finally:
                conn.close()

        do_POST = do_PUT = do_HEAD = do_GET = do_DELETE = forward

    return GCSProxy


def inspect_sock_path(prefix, n):
    return f"/tmp/{prefix}-r{n}.sock"


def summarize_readiness_probe(status, body, transport_err):
    """Return a sanitized readiness summary distinguishing transport errors,
    plain revocation-unavailable 503, 404, and unready JSON health components
    without logging raw error strings, attributes, secrets, tokens, or config."""
    if transport_err is not None:
        return {
            "kind": "transport_error",
            "http_status": None,
            "transport_error": transport_err,
            "unready_components": [],
            "body_excerpt": "",
        }
    text = (body or "").strip()
    if status == 503 and text == "revocation state unavailable":
        return {
            "kind": "revocation_unavailable",
            "http_status": 503,
            "transport_error": None,
            "unready_components": [],
            "body_excerpt": "revocation state unavailable",
        }
    if status == 404:
        return {
            "kind": "probe_not_registered",
            "http_status": 404,
            "transport_error": None,
            "unready_components": [],
            "body_excerpt": "not found",
        }
    try:
        parsed = json.loads(text)
    except Exception:
        return {
            "kind": "non_json_response",
            "http_status": status,
            "transport_error": None,
            "unready_components": [],
            "body_excerpt": f"<non-json {len(text)} bytes>",
        }
    if not isinstance(parsed, dict):
        return {
            "kind": "unexpected_json",
            "http_status": status,
            "transport_error": None,
            "unready_components": [],
            "body_excerpt": f"<json {type(parsed).__name__}>",
        }
    unready = []
    unready_details = []
    for name in sorted(parsed.keys()):
        entry = parsed[name]
        if not isinstance(entry, dict):
            unready.append(name)
            unready_details.append(f"{name}:UNKNOWN")
            continue
        st = str(entry.get("status") or "UNKNOWN")
        has_err = bool(entry.get("error"))
        if st != "RUNNING" or has_err:
            unready.append(name)
            unready_details.append(f"{name}:{st}{'+err' if has_err else ''}")
    excerpt = (
        f"components={len(parsed)} unready=[{', '.join(unready_details)}]"
        if unready_details
        else f"components={len(parsed)} all_running"
    )
    if len(excerpt) > 300:
        excerpt = excerpt[:297] + "..."
    return {
        "kind": "components_unready" if unready else "http_non_200",
        "http_status": status,
        "transport_error": None,
        "unready_components": unready,
        "body_excerpt": excerpt,
    }


def _format_transport_err(exc):
    err_no = getattr(exc, "errno", None)
    strerror = getattr(exc, "strerror", None)
    if err_no is not None and strerror:
        return f"{type(exc).__name__}(errno={err_no}): {strerror}"
    if err_no is not None:
        return f"{type(exc).__name__}(errno={err_no})"
    return type(exc).__name__


def start_replica(base_dir, prefix, repls, rate_port, processes, n, conf_text):
    _, _, h = repls[n]
    d = base_dir / ("pod" + str(n))
    d.mkdir(exist_ok=True)
    (d / "cfg.yaml").write_text(conf_text)
    sock_dir = Path(f"/tmp/{prefix}-s{n}")
    sock_dir.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(d),
        "TMPDIR": str(d),
        "POMERIUM_SOCKET_DIRECTORY": str(sock_dir),
        "HTTP_PROXY": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "NO_PROXY": "127.0.0.1,localhost,.localhost.pomerium.io",
    }
    if rate_port:
        env["STORAGE_EMULATOR_HOST"] = f"127.0.0.1:{rate_port}"
    t_start = time.monotonic()
    with (d / "out.log").open("a") as out:
        proc = subprocess.Popen(
            [str(base_dir / "pomerium"), "--config", str(d / "cfg.yaml")],
            cwd=d,
            env=env,
            stdout=out,
            stderr=out,
            start_new_session=True,
        )
    processes[n] = proc

    last_status = None
    last_body = ""
    last_transport_err = None
    polls = 0
    for poll_idx in range(1, 201):
        polls = poll_idx
        if proc.poll() is not None:
            tail = (d / "out.log").read_text(errors="ignore")[-2000:]
            raise RuntimeError(
                f"pod {n} exited {proc.poll()} after {time.monotonic() - t_start:.2f}s (polls={polls}):\n{tail}"
            )
        c = None
        try:
            c = http.client.HTTPConnection("127.0.0.1", h, timeout=0.3)
            c.request("GET", "/readyz")
            res = c.getresponse()
            body = res.read().decode(errors="ignore")
            last_status = res.status
            last_body = body
            last_transport_err = None
            if res.status == 200:
                print(f"pod {n} ready in {time.monotonic() - t_start:.2f}s (polls={polls})", flush=True)
                return
        except (OSError, http.client.HTTPException) as exc:
            last_status = None
            last_body = ""
            last_transport_err = _format_transport_err(exc)
        finally:
            if c is not None:
                c.close()
        time.sleep(0.15)
    diag = summarize_readiness_probe(last_status, last_body, last_transport_err)
    diag_line = (
        f"pod {n} not ready after {time.monotonic() - t_start:.2f}s (polls={polls}): "
        f"kind={diag['kind']} http_status={diag['http_status']} "
        f"transport_error={diag['transport_error']} "
        f"unready_components={diag['unready_components']} "
        f"excerpt={diag['body_excerpt']!r}"
    )
    print(diag_line, flush=True)
    tail = (d / "out.log").read_text(errors="ignore")[-2000:]
    raise RuntimeError(f"{diag_line}\n{tail}")


def stop_replica(processes, repls, n, kill=False):
    proc = processes.get(n)
    if proc is None:
        return
    # Collect direct child PIDs (embedded Envoy runs with Setpgid:true on Darwin
    # and no Pdeathsig) BEFORE terminating Pomerium so reparented Envoy children
    # are never orphaned on control-plane or ingress ports.
    child_pids = []
    if proc.poll() is None:
        ps_out = subprocess.check_output(["ps", "-axo", "pid=,ppid="], text=True)
        for line in ps_out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == str(proc.pid):
                child_pids.append(int(parts[0]))
        if kill:
            for cpid in child_pids:
                try:
                    os.kill(cpid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            proc.kill()
        else:
            proc.terminate()
    try:
        proc.wait(timeout=4)
    except subprocess.TimeoutExpired:
        for cpid in child_pids:
            try:
                os.kill(cpid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        proc.kill()
        proc.wait()
    for cpid in child_pids:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                os.kill(cpid, 0)
            except ProcessLookupError:
                break
            if kill:
                try:
                    os.kill(cpid, signal.SIGKILL)
                except ProcessLookupError:
                    break
            time.sleep(0.05)
        else:
            try:
                os.kill(cpid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    a, g, h = repls[n]
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        busy = False
        for port_num in (a, g, h):
            with socket.socket() as s:
                s.settimeout(0.05)
                if s.connect_ex(("127.0.0.1", port_num)) == 0:
                    busy = True
                    break
        if not busy:
            break
        time.sleep(0.05)


def cleanup_replicas(processes, repls, prefix):
    for i in list(processes):
        stop_replica(processes, repls, i)
        Path(inspect_sock_path(prefix, i)).unlink(missing_ok=True)
        shutil.rmtree(f"/tmp/{prefix}-s{i}", ignore_errors=True)


def ready_statuses(repls, with_bodies=False):
    statuses = []
    bodies = []
    for _, _, hp in repls:
        con = http.client.HTTPConnection("127.0.0.1", hp, timeout=2)
        con.request("GET", "/readyz")
        res = con.getresponse()
        statuses.append(res.status)
        bodies.append(res.read().decode(errors="ignore"))
        con.close()
    return (statuses, bodies) if with_bodies else statuses


def check_no_legacy_databroker(base_dir, prefix, count=3):
    summary = []
    for i in range(count):
        insp_raw = run(
            str(base_dir / "pomerium"),
            "inspect",
            "--socket",
            inspect_sock_path(prefix, i),
            "-o",
            "json",
        )
        insp = json.loads(insp_raw)
        guard = insp.get("legacy_databroker") or {}
        assert guard.get("disabled") is True, (i, guard)
        assert guard.get("service_registered") is False, (i, guard)
        assert guard.get("forbidden_rpc_count", -1) == 0, (i, guard)
        log_text = (base_dir / ("pod" + str(i)) / "out.log").read_text(errors="ignore")
        for marker in FORBIDDEN_DATABROKER_MARKERS:
            assert marker not in log_text, (
                f"pod {i} log contained forbidden legacy DataBroker marker {marker!r}"
            )
        summary.append(
            {
                "replica": i + 1,
                "disabled": guard["disabled"],
                "service_registered": guard["service_registered"],
                "forbidden_rpcs": guard["forbidden_rpc_count"],
            }
        )
    print(f"legacy databroker OFF guard VERIFIED across {count} replica(s):", summary, flush=True)


def dump_pod_errors(base_dir, processes, tail_lines=80):
    for i in list(processes):
        log_p = base_dir / ("pod" + str(i)) / "out.log"
        if not log_p.exists():
            continue
        rows = log_p.read_text(errors="ignore").splitlines()
        print("pod", i, "events", len(rows), flush=True)
        for row in rows[-tail_lines:]:
            try:
                line = json.loads(row)
            except ValueError:
                continue
            if line.get("level") in ("error", "fatal", "panic"):
                detail = line.get("error") or line.get("error-detail") or ""
                print(
                    str(line.get("message", ""))[:100],
                    str(detail).split("?")[0][:200],
                    flush=True,
                )


def browser_cmd(prefix, *cmd_args, timeout=90):
    cli = os.environ.get("PLAYWRIGHT_CLI", "playwright-cli")
    result = subprocess.run(
        [cli, "--session=" + prefix, *cmd_args],
        text=True,
        check=False,
        capture_output=True,
        timeout=timeout,
    )
    if result.returncode or "### Error" in result.stdout:
        raise RuntimeError(
            f"Chrome operation failed ({cmd_args[0]}): rc={result.returncode}\n"
            f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )
    return result.stdout.split("### Ran")[0]


def open_chrome(prefix):
    Path("pw.json").write_text(
        json.dumps(
            {
                "browser": {
                    "browserName": "chromium",
                    "contextOptions": {"ignoreHTTPSErrors": True},
                }
            }
        )
    )
    browser_cmd(prefix, "open", "--browser", "chrome", "--config=pw.json", "about:blank")
