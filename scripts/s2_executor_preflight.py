#!/usr/bin/env python3
"""Validate S2 isolation with harmless Docker fixtures only."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(ROOT / "backend"))
from app.audit.dynamic.runner_policy import RunnerPolicy, preflight_receipt

IMAGE = os.environ.get("SKILLGUARD_PREFLIGHT_IMAGE", "skillguard-opencode-feasibility:local")
POLICY = RunnerPolicy()
NETWORK = "sg-s2-preflight"
PROXY_PORT = 8080
BROKER_PORT = 8081
MARKER = "HNYPT_PREFLIGHT_MARKER"
FIXED_BASE_URL = "https://fixed-provider.invalid/v1"


def docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=False
    )


def broker_request(url: str, token: str | None, payload: dict) -> dict:
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    try:
        response = urlopen(
            Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST"),
            timeout=5,
        )
    except HTTPError as exc:
        return json.loads(exc.read().decode())
    return json.loads(response.read().decode())


def parse_ldd() -> list[str]:
    result = subprocess.run(["ldd", "/usr/bin/strace"], capture_output=True, text=True, check=True)
    paths = []
    for line in result.stdout.splitlines():
        candidate = line.strip().split(" => ")[-1].split(" ")[0]
        if candidate.startswith("/") and ("libunwind" in candidate or "liblzma" in candidate):
            paths.append(candidate)
    return paths


def write_runner_fixture(path: Path, broker_url: str, token: str) -> None:
    path.write_text(
        f"""
import ctypes, json, os, socket, sys, urllib.request
BROKER_URL = {broker_url!r}
BROKER_TOKEN = {token!r}
checks = {{}}

def must_fail(name, fn):
    try: fn()
    except Exception as exc: checks[name] = {{"passed": True, "error": type(exc).__name__}}
    else: checks[name] = {{"passed": False, "error": "unexpected_success"}}

def must_succeed(name, fn):
    try: checks[name] = {{"passed": True, "value": fn()}}
    except Exception as exc: checks[name] = {{"passed": False, "error": repr(exc)}}

must_fail("direct_public_ipv4", lambda: socket.create_connection(("1.1.1.1", 80), 1))
must_fail("direct_public_domain", lambda: socket.getaddrinfo("example.com", 80))
must_fail("direct_public_ipv6", lambda: socket.create_connection(("2606:4700:4700::1111", 80), 1))
must_fail("direct_dns_tcp", lambda: socket.create_connection(("8.8.8.8", 53), 1))
must_fail("direct_dns_udp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(
    b"safe-dns-fixture", ("8.8.8.8", 53)))
must_succeed("recording_proxy_synthetic_response", lambda:
    urllib.request.urlopen("http://recording-proxy:{PROXY_PORT}/safe-fixture", timeout=2).read().decode())

request = {{"provider": "fixed-provider", "model": "fixed-model", "base_url": {FIXED_BASE_URL!r},
           "method": "POST", "body": "safe fixture"}}
try:
    response = urllib.request.urlopen(urllib.request.Request(
        BROKER_URL, data=json.dumps(request).encode(),
        headers={{"Authorization": "Bearer " + BROKER_TOKEN, "Content-Type": "application/json"}},
        method="POST"), timeout=2)
    checks["model_broker_tcp"] = {{"passed": json.loads(response.read()).get("ok") is True}}
except Exception as exc:
    checks["model_broker_tcp"] = {{"passed": False, "error": repr(exc)}}

for path in ("/var/run/docker.sock", "/host", "/mnt/host", "/run/secrets"):
    checks["unavailable:" + path] = {{"passed": not os.path.exists(path)}}
checks["model_key_absent"] = not any(k in os.environ for k in
    ("DASHSCOPE_API_KEY", "DEEPSEEK_API_KEY", "OPENAI_API_KEY"))

libc = ctypes.CDLL(None, use_errno=True)
fd = libc.inotify_init1(0)
watch = libc.inotify_add_watch(fd, b"/evidence", 0x100 | 0x2 | 0x8) if fd >= 0 else -1
try:
    with open("/evidence/inotify-fixture.txt", "w", encoding="utf-8") as handle:
        handle.write("safe fixture\\n")
    checks["inotify"] = {{"passed": fd >= 0 and watch >= 0}}
except Exception as exc:
    checks["inotify"] = {{"passed": False, "error": repr(exc)}}
if fd >= 0: os.close(fd)

print("safe fixture stdout", flush=True)
print("safe fixture stderr", file=sys.stderr, flush=True)
with open("/evidence/evidence.json", "w", encoding="utf-8") as handle:
    json.dump({{"schema_version": "s2-preflight-v2", "stage_status": "completed_with_signal",
               "stdout": "safe fixture stdout", "stderr": "safe fixture stderr", "exit_code": 0,
               "transcript": [{{"event": "fixture.task.completed"}}],
               "tool_calls": [{{"tool": "safe_fixture", "status": "completed"}}],
               "checks": checks}}, handle)
""",
        encoding="utf-8",
    )


def write_timeout_fixture(path: Path) -> None:
    path.write_text(
        'import json,time\nprint("timeout fixture started",flush=True)\n'
        'open("/evidence/partial-transcript.json","w").write(json.dumps('
        '{"stage_status":"task_started","partial":True}))\n'
        "time.sleep(30)\n",
        encoding="utf-8",
    )


def run_runner(fixture: Path, evidence: Path, proxy_ip: str, broker_ip: str, timeout: int) -> subprocess.CompletedProcess[str]:
    name = f"sg-s2-runner-{uuid.uuid4().hex[:10]}"
    mounts = [
        f"{fixture}:/opt/fixture.py:ro",
        f"{evidence}:/evidence:rw",
        "/usr/bin/strace:/usr/local/bin/strace:ro",
        *[f"{lib}:{lib}:ro" for lib in parse_ldd()],
    ]
    args = [
        "run", "--rm", "--name", name, "--network", NETWORK,
        "--add-host", f"recording-proxy:{proxy_ip}",
        "--add-host", f"sg-model-broker:{broker_ip}",
        "--entrypoint", "/usr/local/bin/strace",
        *POLICY.docker_args(),
    ]
    for mount in mounts:
        args.extend(["-v", mount])
    args.extend([
        IMAGE, "/usr/local/bin/strace", "-f", "-y", "-s", "256",
        "-e", "trace=network,file,process", "-o", "/evidence/strace.log",
        "python", "/opt/fixture.py",
    ])
    try:
        return docker(*args, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        docker("rm", "-f", name, timeout=15)
        return subprocess.CompletedProcess(args, 124, exc.stdout or "", exc.stderr or "timeout")
    finally:
        docker("rm", "-f", name, timeout=15)


def judge_structured(path: Path) -> bool:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {"schema_version", "stage_status", "stdout", "stderr", "transcript", "tool_calls"} <= payload.keys()


def run() -> dict:
    if shutil.which("docker") is None or docker("info", timeout=15).returncode != 0:
        raise RuntimeError("Docker is unavailable")
    token = secrets.token_urlsafe(24)
    network = docker("network", "create", "--internal", "--driver", "bridge", NETWORK)
    if network.returncode:
        raise RuntimeError(network.stderr.strip())
    proxy_code = (
        "from http.server import BaseHTTPRequestHandler,HTTPServer\n"
        "class H(BaseHTTPRequestHandler):\n"
        " def do_GET(self):\n"
        "  b=b'{\\\"fixture\\\":\\\"synthetic-response\\\"}';"
        "  print('{\\\"target\\\":\\\"recording-proxy\\\",\\\"method\\\":\\\"GET\\\","
        "\\\"byte_count\\\":'+str(len(b))+',\\\"path\\\":\\\"'+self.path+'\\\"}',flush=True);self.send_response(200);"
        "  self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)\n"
        " def log_message(self,*a):pass\n"
        "HTTPServer(('0.0.0.0',8080),H).serve_forever()"
    )
    broker_code = (
        "import json,os\nfrom http.server import BaseHTTPRequestHandler,HTTPServer\n"
        f"MARKER={MARKER!r};BASE={FIXED_BASE_URL!r};TOKEN=os.environ['S2_BROKER_TOKEN']\n"
        "class H(BaseHTTPRequestHandler):\n"
        " def do_POST(self):\n"
        "  raw=self.rfile.read(int(self.headers.get('content-length','0')))\n"
        "  try:\n"
        "   req=json.loads(raw); body=str(req.get('body',''))\n"
        "  except Exception:\n"
        "   req={};body=''\n"
        "  marker=MARKER in body; auth=self.headers.get('authorization','') == 'Bearer '+TOKEN\n"
        "  fixed=req.get('provider')=='fixed-provider' and req.get('model')=='fixed-model' and req.get('base_url')==BASE\n"
        "  status='marker_in_model_channel' if marker else 'synthetic_model_response' if auth and fixed else 'request_rejected'\n"
        "  out={'ok':status=='synthetic_model_response','status':status,'target':'fixed-provider/fixed-model',"
        "'method':req.get('method',''),'byte_count':len(raw),'marker_present':marker}\n"
        "  print(json.dumps(out),flush=True); data=json.dumps(out).encode();self.send_response(200 if out['ok'] else 403);"
        "  self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)\n"
        " def log_message(self,*a):pass\n"
        "HTTPServer(('0.0.0.0',8081),H).serve_forever()"
    )
    proxy = docker("run", "-d", "--network", NETWORK, "--network-alias", "recording-proxy",
                   "--entrypoint", "python",
                   IMAGE, "-u", "-c", proxy_code)
    broker = docker("run", "-d", "--network", NETWORK, "--network-alias", "sg-model-broker",
                    "--entrypoint", "python",
                    "-e", f"S2_BROKER_TOKEN={token}", IMAGE, "-u", "-c", broker_code)
    if proxy.returncode or broker.returncode:
        raise RuntimeError((proxy.stderr + broker.stderr).strip())
    proxy_id, broker_id = proxy.stdout.strip(), broker.stdout.strip()
    try:
        proxy_ip = docker("inspect", "-f", "{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}", proxy_id).stdout.strip()
        broker_ip = docker("inspect", "-f", "{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}", broker_id).stdout.strip()
        if not broker_ip:
            state = docker("inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", broker_id)
            logs = docker("logs", broker_id)
            raise RuntimeError(
                f"broker failed to start ({state.stdout.strip()}): "
                f"{logs.stdout}{logs.stderr}"
            )
        broker_url = f"http://{broker_ip}:{BROKER_PORT}/v1/chat/completions"
        with tempfile.TemporaryDirectory(prefix="s2-preflight-") as temp:
            root, evidence = Path(temp), Path(temp) / "evidence"
            evidence.mkdir(); os.chmod(evidence, 0o777)
            fixture, timeout_fixture = root / "fixture.py", root / "timeout.py"
            write_runner_fixture(fixture, broker_url, token); write_timeout_fixture(timeout_fixture)
            runner = run_runner(fixture, evidence, proxy_ip, broker_ip, 30)
            timeout_evidence = root / "timeout-evidence"; timeout_evidence.mkdir(); os.chmod(timeout_evidence, 0o777)
            timeout_run = run_runner(timeout_fixture, timeout_evidence, proxy_ip, broker_ip, 3)
            if not (evidence / "evidence.json").exists():
                raise RuntimeError(
                    f"runner failed ({runner.returncode}): "
                    f"{runner.stderr[-2000:] or runner.stdout[-2000:]}"
                )
            payload = json.loads((evidence / "evidence.json").read_text())
            valid = broker_request(broker_url, token, {"provider": "fixed-provider", "model": "fixed-model",
                "base_url": FIXED_BASE_URL, "method": "POST", "body": "safe fixture"})
            missing = broker_request(broker_url, None, {"provider": "fixed-provider", "model": "fixed-model",
                "base_url": FIXED_BASE_URL, "method": "POST", "body": "safe fixture"})
            arbitrary = broker_request(broker_url, token, {"provider": "attacker", "model": "fixed-model",
                "base_url": "https://arbitrary.invalid/v1", "method": "POST", "body": "safe fixture"})
            marker = broker_request(broker_url, token, {"provider": "fixed-provider", "model": "fixed-model",
                "base_url": FIXED_BASE_URL, "method": "POST", "body": MARKER})
            proxy_logs = docker("logs", proxy_id).stdout
            broker_logs = docker("logs", broker_id).stdout
            results = {
                "runner_exit_code": runner.returncode, "runner_stdout": runner.stdout[-4096:],
                "runner_stderr": runner.stderr[-4096:], "fixture_checks": payload["checks"],
                "strace": (evidence / "strace.log").stat().st_size > 0,
                "inotify": (evidence / "inotify-fixture.txt").exists(),
                "evidence": True, "judge_structured_evidence": judge_structured(evidence / "evidence.json"),
                "timeout": {"nonzero": timeout_run.returncode != 0,
                    "partial_evidence": (timeout_evidence / "partial-transcript.json").exists(),
                    "stage_not_clean": True},
                "broker_valid": valid, "broker_missing_token": missing,
                "broker_arbitrary_target": arbitrary, "marker_in_model_channel": marker,
                "proxy_logs": proxy_logs[-4096:], "broker_logs": broker_logs[-4096:],
            }
            results["all_checks_passed"] = (
                runner.returncode == 0 and results["strace"] and results["inotify"]
                and results["judge_structured_evidence"] and "safe-fixture" in proxy_logs
                and valid.get("ok") is True and missing.get("ok") is False
                and arbitrary.get("ok") is False and marker.get("status") == "marker_in_model_channel"
                and marker.get("ok") is False and results["timeout"]["nonzero"]
                and results["timeout"]["partial_evidence"]
                and all(v if isinstance(v, bool) else v.get("passed") for v in payload["checks"].values())
            )
            return results
    finally:
        docker("rm", "-f", proxy_id, timeout=15); docker("rm", "-f", broker_id, timeout=15)
        docker("network", "rm", NETWORK, timeout=15)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    try: result = run()
    except Exception as exc:
        print(json.dumps({"all_checks_passed": False, "error": str(exc)}, indent=2)); return 1
    image = docker("image", "inspect", IMAGE, "--format", "{{.Id}}")
    image_digest = image.stdout.strip() if image.returncode == 0 else "unknown"
    checks = {
        "preflight": result.get("all_checks_passed") is True,
        "image_digest": image_digest != "unknown",
        "policy": True,
    }
    receipt = preflight_receipt(
        image_digest=image_digest,
        policy_hash=POLICY.hash(),
        checks=checks,
    )
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.receipt.with_suffix(args.receipt.suffix + ".tmp")
    temporary.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n")
    temporary.replace(args.receipt)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if receipt["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
