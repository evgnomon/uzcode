#!/usr/bin/env python3
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

"""Shows that `uz --drive` stops at a package's budget, on a board made for it (#118).

A real uz, on a real model, takes real packages from the API and IAM of this
checkout, on a Postgres and a Forgejo in podman, and works in a scratch
repository there, as drive's own account:

- a package with a one-minute budget ends up parked, with its numbers in the
  question and its unfinished work on the package's branch, and splitting the
  rest hands in what's done, as a pull request, and proposes what's left;
- one whose uz is killed halfway keeps what it had used; the uz that comes
  back puts it in the backlog with the reason, takes it up again, and parks it
  once both turns together are past the budget;
- on a day that's past its limit, nothing new is taken.

  budget-test.py

Build first, from the top: make -C lib/api build, and the same in lib/iam and
lib/uz. BIN names the binaries' directory, UZ_MODEL the model. It takes about
eight minutes and a few cents, and leaves nothing.
"""

import hashlib
import json
import os
import pty
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

TOP = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("BIN", TOP / "target/fast")).resolve()
MODEL = os.environ.get("UZ_MODEL", "haiku")
DB = f"uz-budget-test-{os.getpid()}"
FORGE_PORT = 18003
API, IAM = "http://127.0.0.1:18001", "http://127.0.0.1:18101"
MINUTE = 60_000
SLOW = """Today: the scratch repository has no progress.txt.

After: progress.txt has the lines 1 to 200, added one at a time by a shell loop that sleeps 5 seconds after each.

Limits: This tests that uz stops a turn at its budget, so the loop takes longer than there is, on purpose. Start it straight away, in one foreground command with a timeout of 1200 seconds. Don't park, ask, shorten it, put it in the background or commit: being stopped halfway is what should happen.

Proof: The file has 200 lines."""

started = []
failed = []


def check(what, ok, said=""):
    print(f"{'ok  ' if ok else 'FAIL'} {what}" + (f" ({said})" if said and not ok else ""), flush=True)
    if not ok:
        failed.append(what)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs).stdout.strip()


def sql(db, text):
    return run("podman", "exec", "-i", DB, "psql", "-U", "postgres", "-At", "-v", "ON_ERROR_STOP=1", db, input=text)


def serve(name, tmp, env):
    log = open(tmp / f"{name}.log", "w")
    clean = {"PATH": os.environ["PATH"], "HOME": str(tmp), "RUST_LOG": "info", "NO_COLOR": "1"}
    args = [BIN / name] + (["serve"] if name == "uz-iam" else [])
    started.append(subprocess.Popen(args, cwd=tmp, env={**clean, **env}, stdout=log, stderr=log))


def answers(url):
    for _ in range(150):
        try:
            return urllib.request.urlopen(url, timeout=2).status
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    sys.exit(f"{url} never answered")


class Board:
    """The board, as a person who may do everything on it."""

    def __init__(self, key):
        self.key = key

    def call(self, method, path, body=None):
        request = urllib.request.Request(
            API + path, method=method, data=None if body is None else json.dumps(body).encode(),
            headers={"x-api-key": self.key, "content-type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=20) as answer:
                return json.loads(answer.read() or "null")
        except urllib.error.HTTPError as err:
            sys.exit(f"{method} {path}: {err.code} {err.read().decode()}")

    def package(self, title, ms):
        made = self.call("POST", "/work", {"title": title, "body": SLOW, "repo": "ann/scratch", "budget": {"ms": ms}})
        sha = hashlib.sha256(SLOW.encode()).hexdigest()
        self.call("POST", f"/work/{made['key']}/approve", {"sha": sha})
        return made["key"]

    def until(self, key, ok, seconds):
        for _ in range(seconds):
            package = self.call("GET", f"/work/{key}")
            if ok(package):
                break
            time.sleep(1)
        return package


class Uz:
    """`uz --drive --silent` on a terminal of its own, its state in `tmp`."""

    def __init__(self, tmp, key, forge):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("UZ_", "GIT_", "UZCODE_"))}
        env |= {"UZ_API": API, "UZ_DRIVE_API_KEY": key, "UZ_MODEL": MODEL, "UZ_FORGE": forge["url"],
                "UZ_DRIVE_NAME": "budget-test", "XDG_STATE_HOME": str(tmp / "state"), "TERM": "xterm"}
        self.pid, terminal = pty.fork()
        if self.pid == 0:
            os.chdir(tmp)
            os.execve(BIN / "uz", ["uz", "--drive", "--silent"], env)
        threading.Thread(target=self.read, args=(terminal, tmp / "uz.log"), daemon=True).start()

    @staticmethod
    def read(terminal, log):
        with open(log, "ab") as out:
            try:
                while data := os.read(terminal, 4096):
                    out.write(data)
                    out.flush()
            except OSError:
                pass

    def kill(self):
        """As when its machine goes: it gets to say nothing."""
        try:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        except (ProcessLookupError, ChildProcessError):
            pass


def forge_of(tmp):
    """A Forgejo with drive's account on it, and the scratch repository ann/scratch; `git` on that one."""
    file = tmp / "forge.json"
    run(TOP / "lib/api/scripts/test-forge.sh", "start", str(FORGE_PORT), str(file))
    forge = json.loads(file.read_text())
    request = urllib.request.Request(
        forge["url"] + "/api/v1/user/repos", method="POST",
        data=json.dumps({"name": "scratch", "auto_init": True, "default_branch": "main"}).encode(),
        headers={"authorization": f"token {forge['ann']}", "content-type": "application/json"})
    urllib.request.urlopen(request, timeout=20).close()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "UZ_"))}
    look = tmp / "look"
    run("git", "clone", "-q", forge["url"] + "/ann/scratch.git", str(look), env=env)

    def git(*args):
        run("git", "-C", str(look), "fetch", "-q", "origin", env=env)
        return run("git", "-C", str(look), *args, env=env)

    return forge, git


def database():
    run("podman", "run", "-d", "--rm", "--name", DB, "-e", "POSTGRES_PASSWORD=test", "-e", "POSTGRES_DB=api",
        "-p", "127.0.0.1::5432", "docker.io/library/postgres:17-alpine")
    for _ in range(120):
        ready = subprocess.run(["podman", "exec", DB, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-q"], capture_output=True)
        if ready.returncode == 0:
            break
        time.sleep(0.5)
    run("podman", "exec", DB, "createdb", "-U", "postgres", "iam")
    return "postgres://postgres:test@127.0.0.1:" + run("podman", "port", DB, "5432").split(":")[-1]


def people(tmp, url, forge):
    """IAM and the API, a person who answers for the board, and drive: a key for each."""
    clients = tmp / "clients"
    clients.mkdir()
    # What the API asks IAM as, for what someone holds.
    (clients / "uzcode-console").write_text(json.dumps({"secret": "test", "redirect_uris": [f"{API}/auth/callback"], "anyone": True, "subjects": True}))
    serve("uz-iam", tmp, {"UZ_IAM_OIDC_CLIENTS_DIR": str(clients), "UZ_IAM_BIND": IAM[7:], "UZ_IAM_PUBLIC_URL": IAM, "UZ_IAM_DATABASE_URL": f"{url}/iam",
                          "UZ_IAM_SECRET_KEY": secrets.token_hex(16)})
    answers(f"{IAM}/health")
    serve("uz-agent-api", tmp, {"UZCODE_AGENT_NODE_NAME": "test", "UZCODE_AGENT_BIND": API[7:], "UZCODE_AGENT_INTERNAL_URL": API,
                                "UZCODE_AGENT_PUBLIC_URL": API, "UZCODE_AGENT_CONSOLE_URL": API,
                                "UZCODE_AGENT_DATABASE_URL": f"{url}/api", "UZCODE_AGENT_SECRET_KEY": secrets.token_hex(16),
                                "UZCODE_AGENT_IAM_URL": IAM, "UZCODE_AGENT_IAM_CLIENT_SECRET": "test",
                                "UZCODE_AGENT_FORGEJO_URL": forge["url"], "UZCODE_AGENT_FORGEJO_DRIVE_TOKEN": forge["drive"],
                                "UZCODE_AGENT_FORGEJO_MERGE_TOKEN": forge["merge"]})
    answers(f"{API}/health")
    person = str(uuid.uuid4())
    sql("iam", f"""INSERT INTO users (id, email, username, created_at) VALUES ('{person}', 'ada@example.com', 'ada', now());
        INSERT INTO user_roles (user_id, role, granted_by, granted_at) VALUES ('{person}', 'work-owner', 'test', now());""")
    drive = sql("iam", "SELECT id FROM users WHERE username = 'uz-drive'")
    keys = []
    for user, may in ((person, "work.read,work.propose,work.approve,work.plan,work.answer,work.accept"), (drive, "work.read,work.run")):
        key = secrets.token_urlsafe(32)
        name = "ada" if user == person else "uz-drive"
        sql("api", f"""INSERT INTO users (id, username, created_at) VALUES ('{user}', '{name}', now());
            INSERT INTO api_keys (key_hash, user_id, label, created_at, session, permissions)
            VALUES ('{hashlib.sha256(key.encode()).hexdigest()}', '{user}', 'test', now(), false, '{{{may}}}');""")
        keys.append(key)
    return keys


def main(tmp):
    forge, git = forge_of(tmp)
    person, drive = people(tmp, database(), forge)
    board = Board(person)

    key = board.package("One minute", MINUTE)
    uz = Uz(tmp, drive, forge)
    package = board.until(key, lambda p: p["state"] == "parked", 240)
    check("a package with a one-minute budget is parked", package["state"] == "parked" and package["over_budget"] == "asked", package["state"])
    question = next((e for e in reversed(package["events"]) if e["kind"] == "decision"), {"body": "", "options": []})
    print("     " + question["body"].replace("\n", "\n     "))
    print("     " + " | ".join(question["options"]))
    check("within seconds of the minute", MINUTE <= package["used_ms"] < MINUTE + 15_000, package["used_ms"])
    check("with its tokens", package["used_tokens"] > 0)
    branch = key.lower()
    try:
        lines = git("show", f"origin/{branch}:progress.txt").splitlines()
        trailers = git("log", "-1", "--format=%(trailers)", f"origin/{branch}")
    except subprocess.CalledProcessError as err:
        lines, trailers = [], err.stderr
    check("its unfinished work is on its branch", len(lines) > 2, trailers)
    check("the commit names the package", f"Work-Package: {key}" in trailers, trailers)
    check("its session is on the board", len(package["sessions"]) == 1)
    time.sleep(5)
    check("parked, it uses nothing", board.call("GET", f"/work/{key}")["used_ms"] == package["used_ms"])

    board.call("POST", f"/work/{key}/plan", {"budget": {"ms": 10 * MINUTE}})
    board.call("POST", f"/work/{key}/answer", {"answer": question["options"][1]})
    package = board.until(key, lambda p: p["state"] not in ("backlog", "in_progress"), 400)
    check("told to split the rest, uz hands in what's done", package["state"] == "review", package["state"])
    rest = [p["key"] for p in board.call("GET", "/work")["packages"] if p["state"] == "proposal"]
    check("as a pull request", any(link["kind"] == "pr" for link in package["links"]))
    check("and proposes what's left", rest)
    summary = next((e["body"] for e in reversed(package["events"]) if e["kind"] == "summary"), "")
    check("its summary ends with the time and tokens it took", "\n\nTime and tokens so far: " in summary, summary)
    print("     " + summary.replace("\n", "\n     "))

    key = board.package("Cut off halfway", 2 * MINUTE)
    package = board.until(key, lambda p: p["used_ms"] >= MINUTE, 180)
    uz.kill()
    package = board.call("GET", f"/work/{key}")
    had = package["used_ms"]
    check("a killed uz leaves what it had used on the board", had >= MINUTE and package["state"] == "in_progress", f"{had} {package['state']}")
    check("which knew it was on it", package["alive_at"] and not package["silent"], package["alive_at"])
    uz = Uz(tmp, drive, forge)
    package = board.until(key, lambda p: p["state"] == "parked", 240)
    moves = [(e["kind"], e["to_state"]) for e in package["events"] if e["to_state"]]
    back = next((e["body"] for e in package["events"] if (e["kind"], e["to_state"]) == ("update", "backlog")), "")
    check("back, uz gives the package back with the reason", "was cut off" in back, moves)
    check("still approved, and takes it up again", moves[-3:] == [("update", "backlog"), ("transition", "in_progress"), ("decision", "parked")], moves)
    check("the next one is stopped by what both used", package["state"] == "parked" and package["over_budget"] == "asked", package["state"])
    check("which is the budget, not twice it", 2 * MINUTE <= package["used_ms"] < 2 * MINUTE + 15_000, package["used_ms"])

    day = board.call("POST", "/work/limits", {"ms": 3 * MINUTE})
    check("the day is past a limit of three minutes", day["paused"] and day["used_ms"] >= 3 * MINUTE, day)
    key = board.package("Not today", MINUTE)
    time.sleep(35)
    check("so nothing new is taken", board.call("GET", f"/work/{key}")["state"] == "backlog")
    log = (tmp / "state/uzcode/drive.log").read_text()
    check("and uz says why", "today's limit of 3m 00s is reached" in log, log[-500:])
    board.call("POST", "/work/limits", {})
    package = board.until(key, lambda p: p["state"] == "in_progress", 60)
    check("without the limit it goes on", package["state"] == "in_progress", package["state"])
    uz.kill()


if __name__ == "__main__":
    tmp = Path(tempfile.mkdtemp(prefix="uz-budget-test-"))
    try:
        main(tmp)
    finally:
        for process in started:
            process.kill()
        subprocess.run(["podman", "rm", "-f", "-v", DB, "uz-api-test-forge"], capture_output=True)
        if failed or sys.exc_info()[0]:
            print(f"the logs are in {tmp}")
        else:
            # The shells a killed uz left running still write there.
            subprocess.run(["pkill", "-f", str(tmp)], capture_output=True)
            shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(bool(failed))
