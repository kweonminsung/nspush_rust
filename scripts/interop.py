"""Run the ignored test with a disposable CoreDNS instance on loopback."""

import os
from pathlib import Path
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAIN = """
package main

import (
    "github.com/coredns/coredns/core/dnsserver"
    "github.com/coredns/coredns/coremain"
    _ "github.com/coredns/coredns/plugin/bind"
    _ "github.com/coredns/coredns/plugin/tls"
    _ "github.com/coredns/coredns/plugin/hosts"
    _ "github.com/kentzo/coredns-dso"
)

func main() {
    dnsserver.Directives = []string{"bind", "tls", "dso", "hosts"}
    coremain.Run()
}
"""


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test(directory):
    binary = os.environ.get("DNS_PUSH_COREDNS")
    if not binary:
        (directory / "main.go").write_text(MAIN)
        for cmd in [
            ["go", "mod", "init", "interop.local/nspush"],
            ["go", "get", "github.com/kentzo/coredns-dso@v0.1.0"],
            ["go", "build", "-mod=mod", "-o", "coredns", "."],
        ]:
            subprocess.run(cmd, cwd=directory, check=True)
        binary = directory / "coredns"

    openssl = os.environ.get("OPENSSL", "openssl")
    (directory / "openssl.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ext\n"
        "[dn]\n[ext]\nsubjectAltName=DNS:push.test\nbasicConstraints=critical,CA:FALSE\n"
    )
    subprocess.run([
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-sha256",
        "-nodes", "-keyout", "server.key", "-out", "server.pem", "-days", "1",
        "-subj", "/CN=push.test", "-config", "openssl.cnf",
    ], cwd=directory, check=True)
    subprocess.run([openssl, "x509", "-in", "server.pem", "-outform", "DER",
                    "-out", "server.der"], cwd=directory, check=True)

    tls_port = port()
    dns_port = port()
    while dns_port == tls_port:
        dns_port = port()
    (directory / "Corefile").write_text(f"""example.test:{dns_port} {{
    bind 127.0.0.1
    tls server.pem server.key
    dso {{
        tls_port {tls_port}
        push example.test {{
            refresh 200ms
            debounce 0
        }}
    }}
    hosts records {{
        reload 100ms
        ttl 60
        no_reverse
    }}
}}
""")

    def replace(ip):
        text = "2001:db8::1 api.example.test\n"
        if ip:
            text += f"192.0.2.{ip} api.example.test\n"
        staging = directory / "next"
        staging.write_text(text)
        staging.replace(directory / "records")

    replace(None)
    server = subprocess.Popen([binary, "-conf", "Corefile"], cwd=directory)
    try:
        # The plugin pairs its TLS listener with the upstream on the first DNS query.
        probe = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03api\x07example\x04test\0\0\x1c\0\x01"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.2)
            for _ in range(25):
                if server.poll() is not None:
                    raise RuntimeError("CoreDNS exited during startup")
                sock.sendto(probe, ("127.0.0.1", dns_port))
                try:
                    if sock.recv(512)[:2] == probe[:2]:
                        break
                except TimeoutError:
                    continue
            else:
                raise TimeoutError("CoreDNS did not start")
        env = dict(os.environ, DNS_PUSH_TEST_SERVER=f"127.0.0.1:{tls_port}",
                   DNS_PUSH_TEST_NAME="push.test", DNS_PUSH_TEST_CA_DER=str(directory / "server.der"))
        cmd = ["cargo", "test", "--locked", "--test", "interop", "--", "--ignored", "--nocapture"]
        with subprocess.Popen(cmd, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE) as run:
            for line in run.stdout:
                print(line, end="", flush=True)
                for stage, ip in [("subscribed", 10), ("added", 20), ("replaced", None)]:
                    if f"DNS_PUSH_STAGE={stage}" in line:
                        replace(ip)
            if run.wait():
                raise SystemExit(run.returncode)
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="nspush-") as path:
        test(Path(path))
