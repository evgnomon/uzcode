# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
A host for the journey test, speaking to the real API what uzcoded speaks
(lib/daemon/src/relay.rs, lib/api/src/relay.rs): it registers with the
token from the console's hosts page and keeps the relay socket open. It
checks in as a plain host, its kube module off, and turns into a cluster
controller (and a bastion, when `bastion`) only when its token asked for a
cluster (the register answer's `kube`, #145) and `come_up()` says k3s is
up, as the real daemon does a minute or two after it got the settings. On
it, workspaces are made,
stopped, started and closed (as `uz ws` would, but only in its own list),
and each shell, a workspace's or an admin one, is a real `/bin/sh` on a
pseudo-terminal in a scratch directory. `events` says what it was asked,
`output` what each shell printed. As a controller it hands on its
cluster's node groups as the autoscaler would say them (#97), and
rotating a node marks it and brings its successor, as the autoscaler
would start to. And as a controller it is its cluster's token signer
(lib/daemon's signer.rs, #152): it hands out a challenge, takes the
console's passkey assertion on it, and signs a stand-in kubectl token.
"""
import asyncio
import base64
import fcntl
import json
import os
import pty
import shutil
import signal
import struct
import subprocess
import tempfile
import termios
import time

import aiohttp

CLUSTER = "e2e-cluster"


class FakeHost:
    def __init__(self, api, name="e2e-box", bastion=True):
        """`bastion`: once it runs its cluster, it takes admin shells too."""
        self.api, self.name, self.bastion = api.rstrip("/"), name, bastion
        self.events, self.output = [], {}
        self.spaces = {}
        self.shells = {}
        self.secret = None
        self.kube = None
        self.k3s = False
        self.home = tempfile.mkdtemp(prefix="uz-e2e-host-")
        made = int(time.time()) - 3 * 86400
        self.nodes = [self.node("e2e-w-1", made), self.node("e2e-w-2", made)]
        self.decisions = [{"at": made, "type": "Normal", "reason": "NodeCreated", "group": "workers", "message": "made e2e-w-2 in fsn1"}]
        self.http = None
        self.ws = None
        self.challenges = set()
        # The admins' passkeys, as the user config delivers them (#152).
        self.admin_passkeys = []

    @property
    def controller(self):
        """It runs its own cluster: its token asked for one, and k3s came up."""
        return bool(self.kube and self.kube.get("enabled")) and self.k3s

    async def come_up(self):
        """k3s is up, as the kube module installs it once it has the settings: it says so."""
        self.k3s = True
        await self.heartbeat(self.http)
        if self.ws is not None:
            await self.report()

    @staticmethod
    def node(name, made, state="ready"):
        return {"name": name, "state": state, "provider": "hetzner", "location": "fsn1", "server_type": "cx23",
                "created": made, "up_to_date": True, "hourly": 0.0072}

    def status(self):
        """The node groups, as the autoscaler's status ConfigMap has them."""
        now = int(time.time())
        hourly = sum(n.get("hourly", 0) for n in self.nodes)
        workers = {"name": "workers", "role": "worker", "zone": "worker", "size": 2, "hourly": hourly, "month_cost": 1.25,
                   "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["fsn1", "nbg1"]}], "nodes": self.nodes}
        return {"at": now, "currency": "EUR", "month": time.strftime("%Y-%m", time.gmtime(now)),
                "groups": [workers], "events": self.decisions}

    def listing(self):
        return [{"name": n, "state": s, "user": u, "image": "e2e"} for n, (s, u) in sorted(self.spaces.items())]

    async def register(self, http, token):
        body = {"token": token, "name": self.name, "machine_id": "e2e-" + os.urandom(6).hex(), "version": "e2e", "arch": "x86_64", "os": "e2e Linux"}
        async with http.post(f"{self.api}/hosts/register", json=body) as r:
            r.raise_for_status()
            answer = await r.json()
            self.secret, self.kube = answer["secret"], answer.get("kube")
        self.events.append("registered" + (" for a cluster" if self.kube else ""))
        await self.heartbeat(http)

    async def heartbeat(self, http):
        modules = [{"name": "relay", "status": "ok"}, {"name": "kube", "status": "ok" if self.controller else "off"}]
        body = {"version": "e2e", "uptime_seconds": 60, "modules": modules}
        if self.controller:
            modules.append({"name": "signer", "status": "ok"})
            if self.bastion:
                modules.append({"name": "shell", "status": "ok"})
            body.update(workspaces=self.listing(), cluster_id=CLUSTER)
        async with http.post(f"{self.api}/hosts/heartbeat", json=body, headers=self.auth()) as r:
            r.raise_for_status()

    def auth(self):
        return {"Authorization": f"Bearer {self.secret}"}

    async def run(self, token):
        """Registers with `token`, then carries the relay socket until cancelled."""
        async with aiohttp.ClientSession() as http:
            self.http = http
            await self.register(http, token)
            url = self.api.replace("http", "ws", 1) + "/hosts/connect"
            async with http.ws_connect(url, headers=self.auth(), heartbeat=20) as ws:
                self.ws = ws
                self.events.append("connected")
                await self.report()
                try:
                    async for msg in ws:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await self.on(json.loads(msg.data))
                finally:
                    for s in list(self.shells.values()):
                        s.kill()
                    shutil.rmtree(self.home, ignore_errors=True)

    async def report(self):
        if not self.controller:
            return
        await self.ws.send_str(json.dumps({"type": "workspaces", "cluster_id": CLUSTER, "workspaces": self.listing()}))
        await self.ws.send_str(json.dumps({"type": "groups", "cluster_id": CLUSTER, "status": self.status()}))

    async def on(self, m):
        kind = m.get("type")
        if kind == "workspace":
            await self.act(m)
        elif kind == "group":
            await self.rotate(m)
        elif kind == "signer":
            await self.sign(m)
        elif kind == "open":
            who = f"admin {m.get('who', '')}" if m.get("host") else f"ws {m.get('workspace')}"
            self.events.append(f"open {m['session']} {who}")
            if m.get("kube_token"):
                self.events.append(f"kube token {m['kube_token']}")
            if not m.get("host") and self.spaces.get(m.get("workspace"), ("",))[0] != "running":
                await self.ws.send_str(json.dumps({"type": "closed", "session": m["session"], "reason": "it isn't running"}))
                return
            home = os.path.join(self.home, "admin") if m.get("host") else self.home
            self.shells[m["session"]] = Shell(self, m["session"], m.get("cols", 80), m.get("rows", 24), home)
        elif kind == "input" and m.get("session") in self.shells:
            self.shells[m["session"]].write(m.get("data", ""))
        elif kind == "resize" and m.get("session") in self.shells:
            self.shells[m["session"]].resize(m.get("cols", 80), m.get("rows", 24))
        elif kind == "close" and m.get("session") in self.shells:
            self.events.append(f"close {m['session']}")
            self.shells.pop(m["session"]).kill()

    async def sign(self, m):
        """The signer's side: a challenge, a token for a passkey's assertion
        on it (the touch checked as far as a stand-in can), a fresh token."""
        do, done = m.get("do"), {"type": "done", "request": m.get("request")}
        self.events.append(f"signer {do}")
        if do == "challenge":
            challenge = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
            self.challenges.add(challenge)
            done["result"] = {"challenge": challenge, "rp_id": "localhost", "allow": self.admin_passkeys}
        elif do == "sign":
            a = m.get("assertion") or {}
            try:
                raw = a.get("clientDataJSON", "")
                said = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
            except ValueError:
                said = {}
            mine = a.get("id") in self.admin_passkeys
            if mine and said.get("type") == "webauthn.get" and said.get("challenge") in self.challenges and a.get("signature"):
                self.challenges.discard(said["challenge"])
                done["result"] = {"token": "e2e-kube-token", "session": "e2e-session"}
            else:
                done["error"] = "That isn't a passkey's touch on a challenge of mine."
        elif do == "refresh":
            done["result"] = {"token": "e2e-kube-token-2"}
        else:
            done["error"] = f"can't {do}"
        await self.ws.send_str(json.dumps(done))

    async def act(self, m):
        name, do = m.get("workspace", ""), m.get("do", "")
        self.events.append(f"{do} {name}" + (f" {m['user']}" if m.get("user") else ""))
        error = None
        if do == "make":
            if name in self.spaces:
                error = f"there's a workspace {name} already"
            else:
                self.spaces[name] = ("starting", m.get("user", ""))
        elif name not in self.spaces:
            error = f"no workspace {name}"
        elif do in ("close", "purge"):
            del self.spaces[name]
        elif do == "stop":
            self.spaces[name] = ("stopped", self.spaces[name][1])
        elif do == "start":
            self.spaces[name] = ("starting", self.spaces[name][1])
        # The new list first, then that it's done, as uzcoded does: the page
        # looks once it's done, and has to find what changed.
        await self.report()
        await self.ws.send_str(json.dumps({"type": "done", "request": m["request"], **({"error": error} if error else {})}))
        if not error and do in ("make", "start"):
            # It comes up a moment later, as a pod would.
            await asyncio.sleep(1)
            if self.spaces.get(name, ("",))[0] == "starting":
                self.spaces[name] = ("running", self.spaces[name][1])
                await self.report()

    async def rotate(self, m):
        """Marks the node (or the group's) out of date; its successor comes up, as the autoscaler does."""
        group, node = m.get("group", ""), m.get("node")
        self.events.append(f"{m.get('do')} {group} {node or '*'}")
        marked = [n for n in self.nodes if group == "workers" and (node is None or n["name"] == node)]
        for n in marked:
            n.update(state="replacing", up_to_date=False, out_of_date="marked to be rotated")
        error = None if marked else f"{node or group} is no node of {group}"
        if marked:
            self.nodes.append(self.node("e2e-w-3", int(time.time()), "creating"))
            self.decisions.insert(0, {"at": int(time.time()), "type": "Normal", "reason": "RotationStarted", "group": group,
                                      "message": f"{marked[0]['name']} is out of date (marked to be rotated): e2e-w-3 comes up first"})
        await self.ws.send_str(json.dumps({"type": "done", "request": m["request"], **({"error": error} if error else {})}))
        await self.report()

    async def send(self, frame):
        """Sends `frame` (bytes or a dict), unless the socket is gone."""
        try:
            if isinstance(frame, bytes):
                await self.ws.send_bytes(frame)
            else:
                await self.ws.send_str(json.dumps(frame))
        except (aiohttp.ClientError, ConnectionError, RuntimeError):
            pass

    def said(self, session):
        return self.output.get(session, b"").decode(errors="replace")

    # What journey.py asks of a host, real_host.RealHost's too.
    patience = 20  # how long its slow parts may take, in seconds
    slow = 1  # how much longer than this host its quick parts may take
    groups = True  # it hands on node groups to rotate
    records = False  # it keeps session logs
    held = True  # its k3s comes up when come_up() says so
    installs = True  # the hosts page's command runs on it

    def log(self):
        """What it was asked, to say why a check failed."""
        return str(self.events)

    async def saw(self, what, *args):
        """Whether it was asked `what` (with `args`)."""
        if what == "admin":
            return any(e.startswith("open ") and e.endswith(f" admin {args[0]}") for e in self.events)
        return " ".join((what, *args)) in self.events

    async def shells_in(self, where):
        """How many shells opened in workspace `where`, or admin ones."""
        kind = ["admin"] if where == "admin" else ["ws", where]
        return sum(1 for e in self.events if e.startswith("open ") and e.split()[2:2 + len(kind)] == kind)

    async def typed(self, where):
        """What each shell in workspace `where` (or the admin ones) left in
        its ~/.e2e-PID, by PID."""
        home = os.path.join(self.home, "admin") if where == "admin" else self.home
        found = {}
        for f in os.listdir(home) if os.path.isdir(home) else []:
            if f.startswith(".e2e-"):
                with open(os.path.join(home, f), errors="replace") as text:
                    found[f[5:]] = text.read().replace("\n", " ")
        return found

    async def recorded(self, who, text):
        return False

    async def calls_home(self):
        """Whether it's still at it: a heartbeat goes through and the relay socket is up."""
        try:
            await self.heartbeat(self.http)
        except Exception as err:  # noqa: BLE001 - say what it was
            return repr(err)
        return "ok" if self.ws is not None and not self.ws.closed else "its relay socket is down"


class Shell:
    """`/bin/sh -i` on a pseudo-terminal, its output going back on the socket."""

    def __init__(self, host, session, cols, rows, home):
        self.host, self.session = host, session
        os.makedirs(home, exist_ok=True)
        self.master, slave = pty.openpty()
        self.resize(cols, rows)
        env = {"PATH": "/usr/bin:/bin", "HOME": home, "PS1": "$ ", "TERM": "xterm-256color"}
        self.proc = subprocess.Popen(
            ["/bin/sh", "-i"], stdin=slave, stdout=slave, stderr=slave, cwd=home, env=env, start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
        )
        os.close(slave)
        os.set_blocking(self.master, False)
        asyncio.get_running_loop().add_reader(self.master, self.readable)

    def readable(self):
        try:
            data = os.read(self.master, 65536)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if data:
            self.host.output[self.session] = self.host.output.get(self.session, b"") + data
            asyncio.ensure_future(self.host.send(struct.pack(">I", self.session) + data))
            return
        asyncio.get_running_loop().remove_reader(self.master)
        code = self.proc.wait()
        os.close(self.master)
        if self.host.shells.pop(self.session, None) is self:
            self.host.events.append(f"exited {self.session}")
            asyncio.ensure_future(self.host.send({"type": "closed", "session": self.session, "code": code}))

    def write(self, data):
        os.write(self.master, data.encode())

    def resize(self, cols, rows):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def kill(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
