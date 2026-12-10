"""Loopback-only compatibility smoke. Usage: python3 tests/local_compat.py OLD NEW [SWIFT_DECODER]."""
import contextlib
import hashlib
import http.server
import itertools
import json
import os
import pathlib
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ORIGIN_BODY = bytes(range(256)) * 32768  # 8 MiB
DIGEST = hashlib.sha256(ORIGIN_BODY).digest()


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/fixture":
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Length", str(len(ORIGIN_BODY)))
        self.end_headers()
        self.wfile.write(ORIGIN_BODY)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def child(args, env):
    p = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield p
    finally:
        p.terminate()
        try:
            p.wait(3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def distinct_ports():
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        return ["127.0.0.1:%d" % s.getsockname()[1] for s in sockets]


def pair(server, client, port, root, decoder):
    tunnel, proxy, stats = distinct_ports()
    env = {k: v for k, v in os.environ.items() if not k.startswith("VEIL22_") and not k.lower().endswith("_proxy")}
    token = secrets.token_urlsafe(24)
    env["VEIL22_STATS_TOKEN"] = token
    keys = json.loads(subprocess.check_output([server, "keygen"], env=env))
    common = {"mode": "direct-aead", "padding": "off", "identity_psk": keys["identity_psk"]}
    sc = dict(common, listen=tunnel, private_key=keys["private_key"])
    cc = dict(common, listen=proxy, server=tunnel, server_public_key=keys["server_public_key"],
              user_psk=keys["user_psk"], pq=True, route_mode="global", pool_connections=1,
              rule_options={"custom_rules": ["DOMAIN,fixture-%d.test,DIRECT" % i for i in range(1000)]})
    for name, config in [("s", sc), ("c", cc)]:
        path = root / name
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(config, f)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def get(path):
        req = urllib.request.Request("http://" + stats + path, headers={"Authorization": "Bearer " + token})
        with opener.open(req, timeout=2) as response:
            return response.read()

    with child([server, "server", "-c", root / "s"], env) as srv, child(
            [client, "client", "-c", root / "c", "-stats", stats], env) as cli:
        until = time.monotonic() + 8
        while True:
            if srv.poll() is not None or cli.poll() is not None:
                raise RuntimeError("fixture core exited during startup")
            try:
                get("/status")
                break
            except OSError:
                if time.monotonic() >= until:
                    raise
                time.sleep(0.05)
        url = "http://127.0.0.1:%d/fixture" % port
        for _ in range(3):
            body = subprocess.check_output(["curl", "--disable", "--fail", "--silent", "--show-error",
                                            "--noproxy", "", "--socks5-hostname", proxy, "--max-time", "12", url], env=env)
            if len(body) != len(ORIGIN_BODY) or hashlib.sha256(body).digest() != DIGEST:
                raise RuntimeError("wrong body delivered")
        status, history = get("/status?compact=1"), get("/connections?limit=30")
        s = json.loads(status)
        if s["proxy_conns"] < 3 or s["direct_conns"] or s["custom_rule_count"] != 1000 or s["rx_bytes"] < len(ORIGIN_BODY):
            raise RuntimeError("traffic did not traverse the proxy")
        if decoder:
            subprocess.run([decoder], input=b'{"status":' + status + b',"history":' + history + b'}', check=True)
        return len(status)


def main():
    old, new, *decoder = [str(pathlib.Path(a).resolve(strict=True)) for a in sys.argv[1:]]
    bins = {"old": old, "new": new}
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin, tempfile.TemporaryDirectory() as d:
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            for s, c in itertools.product(bins, repeat=2):
                size = pair(bins[s], bins[c], origin.server_port, pathlib.Path(d), decoder[0] if decoder else None)
                print("server=%s client=%s: 3 x 8 MiB SHA-256 OK; poll=%d bytes" % (s, c, size))
        finally:
            origin.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
