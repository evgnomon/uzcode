# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
The real host for the journey test (E2E_HOST=real): `uzcoded` built from
the checkout on a Debian with systemd in a container (real_host/), which
the hosts page's command puts it on, as it would a new user's server. The
daemon does the rest itself: it registers with the token, installs k3s
with its official installer as its token asked, and carries the console's
workspaces, shells and admin shells on its relay socket. It's a bastion
(`gateway` in /etc/uz/config.toml, as `uz bastion apply` leaves it), so
it takes admin shells and records them in its session logs.

It answers what journey.py asks of a host as fake_host.FakeHost does, by
looking at the container: the daemon's journal, the workspaces' pods,
the shells' processes and files, the session logs. It takes minutes,
where the fake host takes seconds: `patience` says how long the slow
parts may take.

scripts/e2e.sh builds the image and uzcoded and says where with
E2E_HOST_IMAGE, E2E_UZCODED and E2E_HOST_CONTAINER (the container's
name); E2E_PODMAN is how podman runs (`sudo -n podman` by default: k3s
needs a rootful container).
"""
import asyncio
import os
import re
import shlex
import shutil
import tempfile

PODMAN = shlex.split(os.environ.get("E2E_PODMAN", "sudo -n podman"))
IMAGE = os.environ.get("E2E_HOST_IMAGE", "localhost/uz-e2e-host")
UZCODED = os.environ.get("E2E_UZCODED", "")
# What `uz bastion apply` would leave: the host passes on its cluster's API.
BASTION = 'gateway = ["tcp:6443:127.0.0.1"]\n'
# The workspaces' namespace (lib/daemon/src/relay.rs).
NAMESPACE = "workspace"


class RealHost:
    patience = 600
    slow = 4
    groups = False
    records = True
    held = False
    # The command runs on it; a kept host that's registered skips it.
    installs = True
    # How much of the daemon's journal from before the run to read.
    history = "10"

    def __init__(self, api, name="e2e-box"):
        self.api, self.name = api.rstrip("/"), name
        self.container = os.environ.get("E2E_HOST_CONTAINER") or f"uz-e2e-host-{os.getpid()}"
        self.events, self.journal = [], ""
        self.tmp = tempfile.mkdtemp(prefix="uz-e2e-real-")
        self.server = None
        self.error = None
        self.ps = ""

    async def podman(self, *args, check=True, stdin=None):
        """`podman ARGS...`: what it printed."""
        proc = await asyncio.create_subprocess_exec(
            *PODMAN, *args, stdin=asyncio.subprocess.PIPE if stdin else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await proc.communicate(stdin)
        text = out.decode(errors="replace")
        if check and proc.returncode:
            raise RuntimeError(f"podman {' '.join(args[:3])}... failed ({proc.returncode}): {text[-2000:]}")
        return text

    async def sh(self, script, check=False):
        """`script` as root on the host."""
        return await self.podman("exec", self.container, "sh", "-c", script, check=check)

    async def forward(self, reader, writer):
        """One connection from the host to the API, carried both ways."""
        try:
            up_r, up_w = await asyncio.open_connection(*self.api_address())
        except OSError:
            writer.close()
            return

        async def pipe(r, w):
            try:
                while data := await r.read(65536):
                    w.write(data)
                    await w.drain()
            except (ConnectionError, asyncio.CancelledError):
                pass
            finally:
                w.close()

        await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))

    def api_address(self):
        rest = self.api.split("://", 1)[1].split("/", 1)[0]
        host, _, port = rest.rpartition(":")
        return (host or rest).replace("localhost", "127.0.0.1"), int(port or 80)

    async def run(self, token):
        """Starts the host, runs the hosts page's command on it with `token`,
        and keeps it until cancelled; then it's removed."""
        try:
            await self.start()
            command = f"curl -fsSL {self.api}/hosts/install | sh -s {shlex.quote(token)}"
            said = await self.podman("exec", "-e", "UZ_UZCODED=/opt/uzcoded", self.container, "sh", "-c", command, check=False)
            self.events.append("installed: " + " / ".join(said.strip().splitlines()[-3:]))
            await asyncio.Event().wait()
        except Exception as e:
            self.error = e
            raise
        finally:
            await self.stop()

    async def start(self):
        if not UZCODED or not os.path.exists(UZCODED):
            raise RuntimeError(f"E2E_UZCODED {UZCODED!r} is no uzcoded; scripts/e2e.sh builds it")
        os.chmod(self.tmp, 0o755)
        self.server = await asyncio.start_unix_server(self.forward, path=os.path.join(self.tmp, "api.sock"))
        os.chmod(os.path.join(self.tmp, "api.sock"), 0o777)
        # The port its localhost has the API on, the one in the API's address.
        with open(os.path.join(self.tmp, "api.env"), "w") as f:
            f.write(f"API_PORT={self.api_address()[1]}\n")
        await self.podman("rm", "-f", "-v", self.container, check=False)
        await self.create("-v", f"{UZCODED}:/opt/uzcoded:ro", "-v", f"{self.tmp}:/mnt/e2e")
        await self.boot()

    async def create(self, *more):
        """The host's container, with `more` arguments to podman run."""
        await self.podman(
            "run", "-d", "--name", self.container, "--hostname", self.name,
            "--privileged", "--systemd=always", "--cgroupns=private",
            # Off the container's overlay: k3s's containerd snapshots its
            # images there, and the kubelet idmaps the workspaces' volumes
            # (they run in user namespaces), which overlayfs can't.
            "-v", "/var/lib/rancher", "-v", "/var/lib/kubelet", "-v", "/lib/modules:/lib/modules:ro",
            *more, IMAGE)

    async def boot(self):
        """Until its systemd is up; then it's made a bastion, and its
        daemon's journal is followed."""
        for _ in range(100):
            state = (await self.sh("systemctl is-system-running")).strip()
            if state in ("running", "degraded"):
                break
            await asyncio.sleep(0.3)
        self.events.append(f"booted ({state})")
        # A bastion, as its operator's bundle makes it.
        await self.sh(f"install -d -m 750 /etc/uz && printf %s {shlex.quote(BASTION)} >/etc/uz/config.toml && chmod 600 /etc/uz/config.toml", check=True)
        self.follower = asyncio.create_task(self.follow())

    async def follow(self):
        """The daemon's journal, as it's written."""
        proc = await asyncio.create_subprocess_exec(
            *PODMAN, "exec", self.container, "journalctl", "-u", "uzcode", "-n", self.history, "-f", "-o", "cat", "--no-pager",
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            while line := await proc.stdout.readline():
                self.journal += line.decode(errors="replace")
        finally:
            if proc.returncode is None:
                proc.kill()

    async def stop(self):
        task = getattr(self, "follower", None)
        if task:
            task.cancel()
        if os.environ.get("E2E_KEEP_HOST"):
            print(f"e2e: the host is kept: {' '.join(PODMAN)} exec -it {self.container} bash")
        else:
            await self.podman("rm", "-f", "-t", "0", "-v", self.container, check=False)
        if self.server:
            self.server.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def come_up(self):
        """Nothing to do: the daemon brings k3s up by itself."""

    # What it was asked, from the daemon's journal (relay.rs, callhome.rs).
    SAID = {
        "connected": lambda: r"relay: connected to ",
        "registered for a cluster": lambda: r"callhome: this host runs a single-node Kubernetes cluster",
        "make": lambda name, user: rf'relay: Make \{{ user: "{re.escape(user)}" \}} workspace {re.escape(name)},',
        "stop": lambda name: rf"relay: Stop workspace {re.escape(name)},",
        "start": lambda name: rf"relay: Start workspace {re.escape(name)},",
        "close": lambda name: rf"relay: Close workspace {re.escape(name)},",
        "admin": lambda who: rf"relay: admin shell \d+ for {re.escape(who)},",
    }

    def alive(self):
        if self.error:
            raise RuntimeError(f"the host is gone: {self.error}")

    def log(self):
        """What it did, to say why a check failed."""
        return f"{self.events}\nshells: {self.ps}\nuzcoded's journal ends:\n{self.journal[-3000:]}"

    async def saw(self, what, *args):
        """Whether it was asked `what` (with `args`), as FakeHost's events say it."""
        self.alive()
        return bool(re.search(self.SAID[what](*args), self.journal))

    async def shells_in(self, where):
        """How many shells are open in workspace `where`, or admin ones."""
        self.alive()
        if where == "admin":
            return len(re.findall(r"relay: admin shell \d+ for ", self.journal))
        # Each is `su -l USER` in the workspace's pod (relay.rs); k3s hides
        # the arguments of the kubectl that runs it.
        each = 'for c in /proc/[0-9]*/cmdline; do tr "\\0" " " <"$c" 2>/dev/null; echo; done | grep "^su -l "'
        out = await self.podman("exec", self.container, "k3s", "kubectl", "exec", "-n", NAMESPACE, f"deployment/ws-{where}",
                                "-c", "workspace", "--", "sh", "-c", each, check=False)
        self.ps = out.strip()
        return sum(1 for line in self.ps.splitlines() if line.startswith("su -l "))

    async def typed(self, where):
        """What each shell in workspace `where` (or the admin ones) left in
        its ~/.e2e-PID, by PID."""
        each = 'for f in /home/*/.e2e-*; do [ -f "$f" ] && printf "%s %s\\n" "${f##*-}" "$(tr "\\n" " " <"$f")"; done'
        if where == "admin":
            out = await self.sh(each.replace("/home/*/", "/home/admin/"))
        else:
            out = await self.podman("exec", self.container, "k3s", "kubectl", "exec", "-n", NAMESPACE, f"deployment/ws-{where}",
                                    "-c", "workspace", "--", "sh", "-c", each, check=False)
        found = {}
        for line in out.splitlines():
            pid, _, text = line.partition(" ")
            if pid.isdigit():
                found[pid] = text
        return found

    async def recorded(self, who, text):
        """Whether an admin session of `who` is in the session logs with `text` in it."""
        out = await self.sh(f"grep -l -F {shlex.quote(who)} /var/log/uzcode/sessions/* | xargs -r grep -l -F {shlex.quote(text)}")
        return bool(out.strip())

    async def calls_home(self):
        """Whether it's still at it: the daemon runs, the API knows it, and
        its relay socket is up."""
        active = (await self.sh("systemctl is-active uzcode")).strip()
        if active != "active":
            return f"uzcode is {active}"
        tail = self.journal.rsplit("relay: connected to ", 1)[-1]
        if "doesn't know this host any more" in tail:
            return "the API forgot it"
        if "relay: connected to " not in self.journal or "connecting again" in tail:
            return "its relay socket is down: " + tail[-300:]
        return "ok"



class KeptHost(RealHost):
    """The host the journey keeps on a live site (E2E_HOST=kept,
    scripts/e2e_site.sh): the same container on this machine from one run
    to the next, so it stays registered, and no server is made for a run.

    The first run, or one after the container was lost, makes it and runs
    the hosts page's command in it verbatim: the release's uzcoded, from
    the site's API over the internet, as a user's machine gets it. Later
    runs find it registered and only start it, should it be stopped; the
    daemon keeps its k3s and calls home by itself. The account keeps one: a
    walk from another machine takes this one off the page, and the next walk
    here starts a new one.

    Its journal goes back over earlier runs, so what the journey looks for
    in it is named for this run (the workspace, the TAG in what's typed).
    """

    history = "all"

    def __init__(self, api, name="e2e-box"):
        super().__init__(api, name)
        self.container = os.environ.get("E2E_HOST_CONTAINER") or "uz-e2e-kept"

    async def ready(self):
        """Starts the kept host, making it when there's none: whether the
        command has to run on it."""
        running = (await self.podman("inspect", "-f", "{{.State.Running}}", self.container, check=False)).strip()
        if running == "false":
            await self.podman("start", self.container)
        elif running != "true":
            await self.create("--restart=always")
        await self.boot()
        registered = await self.registered()
        if running in ("true", "false") and not registered:
            # Taken off the page: a new one, as a user's new machine is.
            self.follower.cancel()
            self.journal = ""
            await self.podman("rm", "-f", "-t", "0", "-v", self.container)
            await self.create("--restart=always")
            await self.boot()
        self.installs = not registered
        self.events.append("registered" if registered else "not registered")
        return self.installs

    async def registered(self):
        """Whether it calls home: the daemon drops this file once the API
        doesn't know the host any more."""
        return (await self.sh("test -e /var/lib/uzcode/callhome.toml && echo yes")).strip() == "yes"

    async def run(self, token):
        """Runs the hosts page's command with `token`, when it has to, and
        keeps the host until cancelled; it's left running."""
        try:
            if self.installs and token:
                command = f"curl -fsSL {shlex.quote(self.api)}/hosts/install | sh -s {shlex.quote(token)}"
                said = await self.podman("exec", self.container, "sh", "-c", command, check=False)
                self.events.append("installed: " + " / ".join(said.strip().splitlines()[-3:]))
            await asyncio.Event().wait()
        except Exception as e:
            self.error = e
            raise
        finally:
            task = getattr(self, "follower", None)
            if task:
                task.cancel()
            shutil.rmtree(self.tmp, ignore_errors=True)
