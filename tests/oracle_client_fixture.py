import os, sys, time, tempfile, subprocess, socket
from pathlib import Path
import httpx
if os.getenv("HOST_NET_NS") in (None, os.readlink("/proc/self/ns/net")):
    raise SystemExit("isolated network namespace required")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime"))
from bootstrap import build_context
os.umask(0o077)
os.environ["LOOPBACK_TEST_ROUTES"] = "overview"
with tempfile.TemporaryDirectory(prefix="browser-fixture-", dir=Path.home()) as temp:
    config_dir = Path(temp) / "config"
    cred_dir = Path(temp) / "creds"
    cred_dir.mkdir(parents=True)
    os.environ["LOOPBACK_CONFIG_DIR"] = str(config_dir)
    os.environ["LB_CRED_DIR"] = str(cred_dir)
    port = 2026
    ctx = build_context(config_dir, start_managers=False)
    ctx.config.save({"port": port, "maintenance": {"update_channel": "off", "probe_interval_seconds": 0},
                     "shield": {"enabled": False}})
    password = "test_pass_" + os.urandom(16).hex()
    ctx.auth.set_dashboard_account("test_user", password)
    key = ctx.auth.ensure_connector_key()
    assert key
    for name, value in (("dashboard-username","test_user"),("dashboard-password",password),("connector-key",key)):
        (cred_dir / name).write_text(value)
    with (Path(temp) / "gateway.log").open("w") as log:
        proc = subprocess.Popen([sys.executable, str(Path(__file__).parent / "browser" / "fixture_gateway.py")],
                                stdout=log, stderr=log, env=os.environ)
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("fixture gateway exited")
                try:
                    if httpx.get(base + "/healthz", timeout=.25).status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(.1)
            else:
                raise RuntimeError("fixture gateway not ready")
            result = subprocess.run([sys.executable, str(Path(__file__).with_name("oracle_lab_client.py")),
                                     "--base", base], env=os.environ)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
raise SystemExit(result.returncode)
