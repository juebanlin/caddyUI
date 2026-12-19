"""Exercise the actual image entrypoint and authenticated panel over host networking."""
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import uuid

image = os.environ["IMAGE"]
name = "panel-smoke-" + uuid.uuid4().hex[:12]
password = uuid.uuid4().hex


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    for folder in ("config", "data"):
        (root / folder).mkdir()
    try:
        docker("run", "-d", "--name", name, "--network", "host",
               "-v", f"{root / 'config'}:/config", "-v", f"{root / 'data'}:/data",
               "-e", "CADDY_UI_ADMIN_MODE=mixed",
               "-e", "CADDY_UI_HTTP_BIND=127.0.0.1", "-e", "CADDY_UI_HTTP_PORT=18888",
               "-e", "CADDY_UI_HTTPS_BIND=127.0.0.1", "-e", "CADDY_UI_HTTPS_PORT=18443",
               "-e", "CADDY_UI_TLS_HOST=127.0.0.1", "-e", f"CADDY_UI_ADMIN_PASSWORD={password}", image)
        for attempt in range(60):
            result = subprocess.run(["docker", "exec", name, "caddy-api", "-panel-health"], capture_output=True)
            if result.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Panel did not become healthy")

        # Files created by the container are root-owned (private keys stay 0600).
        # Read only public certificate/config data through docker exec.
        ca_pem = docker("exec", name, "cat", "/config/panel/root.crt")
        context = ssl.create_default_context(cadata=ca_pem)

        def request(secure, method, path, data=None, cookie=None, extra=None):
            conn = (http.client.HTTPSConnection("127.0.0.1", 18443, context=context, timeout=10)
                    if secure else http.client.HTTPConnection("127.0.0.1", 18888, timeout=10))
            headers = {"X-Caddy-UI": "1", "Content-Type": "application/json"}
            if cookie:
                headers["Cookie"] = cookie.split(";", 1)[0]
            headers.update(extra or {})
            conn.request(method, path, json.dumps(data) if data is not None else None, headers)
            response = conn.getresponse()
            result = response.status, dict(response.getheaders()), response.read()
            conn.close()
            return result

        credentials = {"username": "admin", "password": password}
        status, headers, _ = request(True, "POST", "/api/auth/login", credentials)
        assert status == 204
        secure_cookie = headers["Set-Cookie"]
        assert "__Secure-" in secure_cookie and "; Secure" in secure_cookie
        status, headers, _ = request(False, "POST", "/api/auth/login", credentials, extra={"X-Forwarded-Proto": "https"})
        assert status == 204
        plain_cookie = headers["Set-Cookie"]
        assert "__Secure-" not in plain_cookie and "; Secure" not in plain_cookie
        assert request(False, "GET", "/api/caddy/panel-access", cookie=secure_cookie)[0] == 401
        assert request(True, "GET", "/api/caddy/panel-access", cookie=plain_cookie)[0] == 401
        status, _, body = request(True, "GET", "/api/caddy/panel-access", cookie=secure_cookie)
        assert status == 200
        config = json.loads(body)
        for key in ("warning", "certificate_source", "recovery"):
            config.pop(key, None)
        config["mode"] = "https"
        assert request(True, "PUT", "/api/caddy/panel-access", config, secure_cookie)[0] == 200
        docker("exec", name, "caddy-api", "-panel-health")

        # Exercise the actual Unix-socket reload and same-name automatic TLS.
        # The panel cert has 127.0.0.1 in its SANs; business must still issue its
        # own certificate and never import the panel's listeners/certificates.
        root_config = docker("exec", name, "cat", "/etc/caddy/Caddyfile")
        assert "import /config/panel/" not in root_config
        business_config = "https://127.0.0.1:19443 {\n bind 127.0.0.1\n tls internal\n respond business-ok\n}\n"
        subprocess.run(["docker", "exec", "-i", name, "sh", "-c", "cat > /config/sites/isolation-smoke.conf"], input=business_config, text=True, check=True)
        docker("exec", name, "caddy", "reload", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile", "--address", "127.0.0.1:2019")
        import socket
        def peer(port, ctx):
            with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as conn:
                    return conn.getpeercert(binary_form=True)
        panel_cert = peer(18443, context)
        for attempt in range(30):
            try:
                business_cert = peer(19443, ssl._create_unverified_context())
                break
            except (OSError, ssl.SSLError):
                time.sleep(1)
        else:
            raise RuntimeError("same-name business certificate was not issued")
        assert business_cert != panel_cert, "panel certificate leaked into business TLS"
        live = docker("exec", name, "wget", "-qO-", "http://127.0.0.1:2019/config/")
        assert "/config/panel/" not in live and ":18443" not in live and ":18888" not in live
        assert peer(18443, context) == panel_cert, "business reload changed panel certificate"
        # A panel-only change must not reload or alter the business instance.
        config["host"] = ""
        assert request(True, "PUT", "/api/caddy/panel-access", config, secure_cookie)[0] == 200
        docker("exec", name, "caddy-api", "-panel-health")
        assert peer(19443, ssl._create_unverified_context()) == business_cert
        original_ca = ca_pem
        docker("restart", name)
        for attempt in range(30):
            result = subprocess.run(["docker", "exec", name, "caddy-api", "-panel-health"], capture_output=True)
            if result.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Restarted panel did not become healthy")
        assert json.loads(docker("exec", name, "cat", "/config/panel/access.json"))["mode"] == "https"
        assert original_ca == docker("exec", name, "cat", "/config/panel/root.crt")
        assert request(True, "GET", "/api/caddy/panel-access", cookie=secure_cookie)[0] == 401
        assert request(True, "POST", "/api/auth/login", credentials)[0] == 204
        assert peer(19443, ssl._create_unverified_context()) == business_cert
        # Supervision must not leave a half-working container after either
        # Caddy instance exits. Stop only the panel via its private admin socket.
        # The container may finish before the exec client receives its reply.
        subprocess.run(["docker", "exec", name, "caddy", "stop", "--address", "unix//tmp/caddy-ui-panel-admin.sock"], capture_output=True)
        for attempt in range(20):
            if docker("inspect", "--format", "{{.State.Running}}", name) == "false":
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("container did not stop after panel process exited")
        assert docker("inspect", "--format", "{{.State.ExitCode}}", name) == "1"
        print("PASS: real image host network, TLS trust, login, scheme isolation, spoof rejection, mode change, restart persistence, same-name automatic business TLS, Unix reload, process supervision")
    except Exception:
        subprocess.run(["docker", "logs", "--tail", "100", name], check=False)
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", name], check=False, capture_output=True)
        # Restrict ownership repair to this freshly created test directory.
        subprocess.run(["sudo", "chown", "-R", f"{os.getuid()}:{os.getgid()}", temp], check=True)
