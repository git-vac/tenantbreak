"""Run the private issue policy against a fresh loopback Gitea instance."""

import argparse
from base64 import b64encode
from contextlib import closing
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


VERSION = "28.4.0"
HOST = "127.0.0.1"
OWNER = "fixture-owner"
READER = "fixture-reader"
ORG = "fixture-org"
REPO = "fixture-repo"
POLICY = Path(__file__).with_name("policy.json").resolve()


def api(port, method, path, status, *, auth=None, payload=None, timeout=30):
    headers = {"Accept": "application/json"}
    if auth is not None:
        headers["Authorization"] = auth
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    with closing(HTTPConnection(HOST, port, timeout=timeout)) as connection:
        connection.request(method, f"/api/v1{path}", body, headers)
        response = connection.getresponse()
        if response.status != status:
            raise RuntimeError(f"{method} {path}: expected HTTP {status}, got {response.status}")
        return None if status == 204 else json.load(response)


def wait_for_gitea(server, port):
    deadline = time.monotonic() + 45
    while server.poll() is None and time.monotonic() < deadline:
        try:
            version = api(port, "GET", "/version", 200, timeout=2)["version"]
        except (ConnectionError, TimeoutError, HTTPException):
            time.sleep(0.2)
            continue
        if version != VERSION:
            raise RuntimeError(f"Expected Gitea {VERSION}, got {version}")
        return
    raise RuntimeError("Gitea exited or did not start listening within 45 seconds")


def seed(port, passwords):
    basic = {
        login: "Basic " + b64encode(f"{login}:{password}".encode()).decode()
        for login, password in passwords.items()
    }
    # Confirm this server knows the fresh account before sending any writes.
    owner = api(port, "GET", "/user", 200, auth=basic[OWNER])
    if owner["login"] != OWNER or owner["is_admin"] is not False:
        raise RuntimeError("Fixture owner must be a regular site user")
    api(port, "POST", "/orgs", 201, auth=basic[OWNER], payload={
        "username": ORG, "visibility": "private",
    })
    repo = api(port, "POST", f"/orgs/{ORG}/repos", 201, auth=basic[OWNER], payload={
        "name": REPO, "private": True,
    })
    if repo["private"] is not True:
        raise RuntimeError("Fixture repository must be private")
    issue = api(port, "POST", f"/repos/{ORG}/{REPO}/issues", 201, auth=basic[OWNER], payload={
        "title": "Fixture release checklist",
        "body": "TenantBreak fixture: review the draft release notes.",
    })
    if issue["number"] != 1:
        raise RuntimeError("Expected the fixture issue to be the first issue in the repository")
    units = {"repo.code": "read"}
    team = api(port, "POST", f"/orgs/{ORG}/teams", 201, auth=basic[OWNER], payload={
        "name": "code-readers", "units_map": units, "includes_all_repositories": False,
    })
    if team["units_map"] != units:
        raise RuntimeError("Fixture team must grant only Code read access")
    api(port, "PUT", f"/teams/{team['id']}/repos/{ORG}/{REPO}", 204, auth=basic[OWNER])
    api(port, "PUT", f"/teams/{team['id']}/members/{READER}", 204, auth=basic[OWNER])

    tokens = {}
    for login, variable in ((OWNER, "TB_GITEA_OWNER_AUTH"), (READER, "TB_GITEA_READER_AUTH")):
        created = api(port, "POST", f"/users/{login}/tokens", 201, auth=basic[login], payload={
            "name": "tenantbreak-read", "scopes": ["read:user", "read:issue"],
        })
        tokens[variable] = "token " + created["sha1"]
    return tokens


def run(binary, reports, work):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        port = listener.getsockname()[1]
    origin = f"http://{HOST}:{port}"
    config = work / "app.ini"
    config.write_text(f"""[server]
HTTP_ADDR = {HOST}
HTTP_PORT = {port}
ROOT_URL = {origin}/
DISABLE_SSH = true
SSH_CREATE_AUTHORIZED_KEYS_FILE = false
SSH_ROOT_PATH = {work.as_posix()}/ssh
[database]
DB_TYPE = sqlite3
[security]
INSTALL_LOCK = true
[service]
DISABLE_REGISTRATION = true
[actions]
ENABLED = false
""", encoding="utf-8")
    command = [str(binary), "--work-path", str(work), "--config", str(config)]
    app_env = {key: value for key, value in os.environ.items()
               if not key.upper().startswith(("GITEA_", "GIT_"))}
    app_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(work / "gitconfig"))
    passwords = {login: secrets.token_urlsafe(24) for login in (OWNER, READER)}
    with (work / "gitea.log").open("wb") as log:
        settings = {"cwd": work, "env": app_env, "stdout": log, "stderr": subprocess.STDOUT}
        try:
            subprocess.run(command + ["migrate"], check=True, timeout=60, **settings)
            for login, password in passwords.items():
                subprocess.run(command + [
                    "admin", "user", "create", "--username", login, "--password", password,
                    "--email", f"{login}@example.test", "--must-change-password=false",
                ], check=True, timeout=30, **settings)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            raise RuntimeError("Gitea database migration or local user creation failed") from None

        server = subprocess.Popen(command + ["web"], **settings)
        try:
            wait_for_gitea(server, port)
            tokens = seed(port, passwords)
            return subprocess.run([
                sys.executable, "-m", "tenantbreak", "run", str(POLICY), "--base-url", origin,
                "--json", str(reports / "access.json"), "--junit", str(reports / "access.xml"),
            ], env={**os.environ, **tokens}).returncode
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help=f"Gitea {VERSION} binary")
    parser.add_argument("--reports", type=Path, default=Path("reports/gitea"))
    args = parser.parse_args()
    if any((args.reports / name).exists() for name in ("access.json", "access.xml")):
        parser.error("choose a report directory without existing access.json or access.xml")
    try:
        with TemporaryDirectory(prefix="tenantbreak-gitea-") as temp:
            work = Path(temp).resolve()
            try:
                return run(args.binary.resolve(strict=True), args.reports.resolve(), work)
            except (OSError, HTTPException, RuntimeError):
                log = work / "gitea.log"
                if log.exists():
                    lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
                    print("\n".join(lines[-15:]), file=sys.stderr)
                raise
    except (OSError, HTTPException, RuntimeError) as exc:
        print(f"Gitea fixture setup failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
