#!/usr/bin/env python3
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

"""Shows that `uz kube restore` works, on a cluster made for it (#126).

It founds a hardened cluster of three controllers and a worker at Hetzner,
with a Floating IP for its API and an object storage of its own at UpCloud
for its snapshots and recovery kit. It takes a snapshot, deletes every
server, restores, and compares. What it made goes at the end, also when it
fails; `restore-test.py clean` does that alone, for a run that was killed.

  restore-test.py run      the whole of it, about 40 minutes
  restore-test.py clean    delete what a run left

It needs HCLOUD_TOKEN and UPCLOUD_TOKEN, kubectl, ssh, and the static
binaries of this checkout: cargo build -p uz -p uz-daemon -p
uzcode-autoscaler --target x86_64-unknown-linux-musl. BIN names their
directory. Its nodes run this uzcoded, from a bucket of the test's own.

The Hetzner project may have other clusters in it. Everything this makes is
labelled, only that is deleted, and the autoscaler here runs with
--no-volume-sweep: it would take the other clusters' detached volumes for
leftovers.
"""

import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HCLOUD = "https://api.hetzner.cloud/v1"
UPCLOUD = "https://api.upcloud.com/1.3"
LABEL = "uzcode-test"
VALUE = "restore"
NAME = "uz-restore-test"
CTX = NAME
REGION = "europe-1"
CONTROLLERS = ("cpx22", ["fsn1", "nbg1", "hel1"])
WORKER = ("cx23", ["fsn1", "nbg1"])
STATE = Path(os.environ.get("STATE", Path.home() / ".cache" / NAME))
HOME = STATE / "home"
KUBE = HOME / ".kube" / "config"
BIN = Path(os.environ.get("BIN", "target/x86_64-unknown-linux-musl/debug"))


def say(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


# The two providers.


# What was there before this ran, by id: never deleted, whatever its label.
THEIRS = set()
CLEANING = False


def request(url, token, method="GET", body=None, ok404=False):
    if method == "DELETE" and url.split("?")[0].rsplit("/", 1)[-1] in THEIRS:
        raise RuntimeError(f"{url} was there before the test: not deleting it")
    req = urllib.request.Request(url, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    data = None
    if body is not None:
        req.add_header("Content-Type", "application/json")
        data = json.dumps(body).encode()
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, data, timeout=60) as r:
                left = r.headers.get("ratelimit-remaining")
                # The project's other clusters need theirs.
                if left and int(left) < 600 and not CLEANING:
                    raise RuntimeError(f"only {left} Hetzner requests left this hour")
                text = r.read()
                return json.loads(text) if text else {}
        except urllib.error.HTTPError as e:
            if e.code == 404 and ok404:
                return None
            said = e.read().decode(errors="replace")[:300]
            if e.code < 500 or attempt == 4:
                raise RuntimeError(f"{method} {url}: {e.code} {said}") from None
        except (urllib.error.URLError, TimeoutError):
            if attempt == 4:
                raise
        time.sleep(3)


def hz(path, method="GET", body=None, ok404=False):
    return request(HCLOUD + path, os.environ["HCLOUD_TOKEN"].strip(), method, body, ok404)


def hz_all(kind, query=""):
    found, page = [], 1
    while page:
        d = hz(f"/{kind}?per_page=50&page={page}{query}")
        found += d[kind]
        page = d["meta"]["pagination"]["next_page"]
    return found


def up(path, method="GET", body=None, ok404=False):
    return request(UPCLOUD + path, os.environ["UPCLOUD_TOKEN"].strip(), method, body, ok404)


def everything():
    """What the accounts have, to compare after."""
    seen = {
        f"hetzner {kind}": {str(x["id"]): x.get("name") or x.get("ip") for x in hz_all(kind)}
        for kind in ["servers", "volumes", "floating_ips", "primary_ips", "ssh_keys"]
    }
    seen["upcloud servers"] = {s["uuid"]: s["title"] for s in up("/server")["servers"]["server"]}
    seen["upcloud storages"] = {
        s["uuid"]: s["title"] for s in up("/storage/private")["storages"]["storage"]
    }
    seen["upcloud object storages"] = {s["uuid"]: s["name"] for s in up("/object-storage-2")}
    return seen


# S3, as much of it as this needs.


def s3_sign(method, path, query, headers, payload, secret, now):
    date, stamp = now[:8], now
    signed = ";".join(sorted(headers))
    canonical = "\n".join(
        [
            method,
            urllib.parse.quote(path),
            "&".join(
                f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
                for k, v in sorted(query.items())
            ),
            "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)),
            signed,
            payload,
        ]
    )
    scope = f"{date}/{REGION}/s3/aws4_request"
    text = "\n".join(
        ["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()]
    )
    key = ("AWS4" + secret).encode()
    for part in [date, REGION, "s3", "aws4_request"]:
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return signed, scope, hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


def s3(state, keys, method, path, query=None, body=b""):
    now = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    payload = hashlib.sha256(body).hexdigest()
    host, query = state["endpoint"], query or {}
    headers = {"host": host, "x-amz-content-sha256": payload, "x-amz-date": now}
    signed, scope, sig = s3_sign(method, path, query, headers, payload, keys[1], now)
    url = f"https://{host}{urllib.parse.quote(path)}?{urllib.parse.urlencode(query)}"
    req = urllib.request.Request(url, method=method, data=body or None)
    for k, v in headers.items():
        req.add_header(k, v)
    req.add_header(
        "Authorization",
        f"AWS4-HMAC-SHA256 Credential={keys[0]}/{scope}, SignedHeaders={signed}, Signature={sig}",
    )
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def s3_names(state, keys, bucket):
    text = s3(state, keys, "GET", f"/{bucket}", {"list-type": "2"}).decode()
    return re.findall(r"<Key>([^<]+)</Key>", text)


# Commands. None of them sees the user's own kubeconfig, keys or config.


def environment():
    keep = ["PATH", "LANG", "HCLOUD_TOKEN", "UPCLOUD_TOKEN", "TMPDIR"]
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env |= {"HOME": str(HOME), "KUBECONFIG": str(KUBE), "UZ_KUBE_CONTEXT": CTX}
    env["PATH"] = f"{STATE / 'bin'}:{env['PATH']}"
    return env


def run(*args, stdin=None, check=True, env=None, quiet=False, timeout=600):
    out = subprocess.run(
        [str(a) for a in args],
        input=stdin,
        stdin=subprocess.DEVNULL if stdin is None else None,
        env=environment() | (env or {}),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if not quiet else subprocess.PIPE,
        timeout=timeout,
    )
    if check and out.returncode:
        raise RuntimeError(f"{args[0]} {args[1]}: {out.stdout[-1500:]} {out.stderr or ''}")
    return out


def kubectl(*args, stdin=None, check=True):
    return run("kubectl", "--request-timeout=20s", *args, stdin=stdin, check=check, quiet=True)


def get(*args):
    return json.loads(kubectl("get", *args, "-o", "json").stdout)


def apply(*objects):
    items = {"apiVersion": "v1", "kind": "List", "items": list(objects)}
    kubectl("apply", "-f", "-", stdin=json.dumps(items))


def wait(what, check, seconds, every=10):
    started = time.time()
    last = None
    while time.time() - started < seconds:
        try:
            last = check()
            if last is True:
                say(f"{what}: after {int(time.time() - started)}s")
                return
        except (RuntimeError, subprocess.TimeoutExpired, OSError) as e:
            last = str(e)[-200:]
        time.sleep(every)
    raise RuntimeError(f"{what}: not after {seconds}s ({last})")


def save(state):
    STATE.mkdir(parents=True, exist_ok=True)
    path = STATE / "state.json"
    path.write_text(json.dumps(state, indent=1))
    path.chmod(0o600)


# The cluster.


def storage(state):
    """An object storage of its own: nothing of another cluster is in it."""
    made = up(
        "/object-storage-2",
        "POST",
        {
            "name": f"{NAME}-{state['run']}",
            "region": REGION,
            "configured_status": "started",
            "termination_protection": False,
            "networks": [{"name": "public", "type": "public", "family": "IPv4"}],
            "labels": [{"key": LABEL, "value": VALUE}],
        },
    )
    state["storage"] = made["uuid"]
    save(state)
    base = f"/object-storage-2/{made['uuid']}"

    def running():
        s = up(base)
        ends = [
            e["domain_name"]
            for e in s.get("endpoints", [])
            if e["mode"] == "api" and e["type"] == "public"
        ]
        if s["operational_state"] == "running" and ends:
            state["endpoint"] = ends[0]
            return True
        return s["operational_state"]

    wait("the object storage runs", running, 900)
    buckets = [f"{NAME}-etcd", f"{NAME}-kit", f"{NAME}-files"]
    for b in buckets:
        up(f"{base}/buckets", "POST", {"name": b})
    arn = [f"arn:aws:s3:::{b}" for b in buckets]
    everywhere = [f"{a}/*" for a in arn]
    # As uz's own writer and reader: one puts and lists, one reads.
    for user, actions in [("writer", ["s3:PutObject"]), ("reader", ["s3:GetObject"])]:
        up(f"{base}/users", "POST", {"username": user})
        document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                    "Resource": arn,
                },
                {"Effect": "Allow", "Action": actions, "Resource": everywhere},
            ],
        }
        up(
            f"{base}/users/{user}/inline-policies",
            "POST",
            {"name": "test", "document": json.dumps(document)},
        )
        key = up(f"{base}/users/{user}/access-keys", "POST")
        state[user] = [key["access_key_id"], key["secret_access_key"]]
    save(state)

    def usable():
        for b in buckets:
            s3_names(state, state["writer"], b)
            s3_names(state, state["reader"], b)
        return True

    wait("its keys work", usable, 300)
    public(state, base)


def public(state, base):
    """The builds the nodes run, where anyone can download them."""
    files = f"{NAME}-files"
    up(f"{base}/users", "POST", {"username": "setup"})
    allow = {
        "Effect": "Allow",
        "Action": ["s3:PutBucketPolicy"],
        "Resource": [f"arn:aws:s3:::{files}"],
    }
    up(
        f"{base}/users/setup/inline-policies",
        "POST",
        {"name": "test", "document": json.dumps({"Version": "2012-10-17", "Statement": [allow]})},
    )
    key = up(f"{base}/users/setup/access-keys", "POST")
    keys = [key["access_key_id"], key["secret_access_key"]]
    anyone = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": ["s3:GetObject"],
        "Resource": [f"arn:aws:s3:::{files}/*"],
    }
    policy = json.dumps({"Version": "2012-10-17", "Statement": [anyone]}).encode()

    def opened():
        s3(state, keys, "PUT", f"/{files}", {"policy": ""}, policy)
        return True

    wait("the files are public", opened, 180)
    upload(state)


def upload(state):
    files = f"{NAME}-files"
    daemon = (BIN / "uzcoded").read_bytes()
    state["uzcoded"] = hashlib.sha256(daemon).hexdigest()
    sums = f"{state['uzcoded']}  uzcoded-x86_64\n".encode()
    scaler = gzip.compress((BIN / "uzcode-autoscaler").read_bytes(), 6)
    for name, body in [
        ("uzcoded-x86_64", daemon),
        ("SHA256SUMS", sums),
        ("uzcode-autoscaler.gz", scaler),
    ]:
        s3(state, state["writer"], "PUT", f"/{files}/{name}", body=body)
    state["files"] = f"https://{state['endpoint']}/{files}"
    save(state)


def groups(state):
    offer = lambda g: [{"name": "hetzner", "server_type": g[0], "locations": g[1]}]
    ip = {"ip": state["ip"], "for": "api", "provider": "hetzner", "location": "fsn1"}
    return {
        "controllers": {
            "role": "controller",
            "providers": offer(CONTROLLERS),
            "image": "debian-13",
            "size": 3,
            "floating_ips": [ip],
            "api_from": [state["me"]],
        },
        "workers": {
            "role": "worker",
            "zone": "worker",
            "providers": offer(WORKER),
            "image": "debian-13",
            "size": 1,
        },
    }


def template(group):
    """`uz::kube::groups::Group::template`."""
    text = json.dumps(
        {"image": group["image"], "providers": group["providers"]}, separators=(",", ":")
    )
    return hashlib.sha256(text.encode()).hexdigest()[:10]


def found(state):
    """The first controller, on a new etcd, as a restore's is on an old one."""
    group = groups(state)["controllers"]
    kind, places = CONTROLLERS
    name = f"controllers-t{secrets.token_hex(3)}"[:18]
    labels = {
        "uzcode.ai/group": "controllers",
        "uzcode.ai/template": template(group),
        "uzcode.ai/provider": "hetzner",
        "topology.kubernetes.io/region": places[0],
        "topology.kubernetes.io/zone": places[0],
        "provider": "hetzner",
        "hetzner-location": places[0],
    }
    lines = ", ".join(f'"{k}={v}"' for k, v in labels.items())
    script = f"""#!/bin/sh
set -eu
umask 077
mkdir -p /root/.ssh /etc/uz
echo '{state["login"]}' >> /root/.ssh/authorized_keys
cat > /etc/uz/join.toml <<'UZ_BUNDLE'
host = "{name}"

[kube]
enabled = true
agent = false
cluster_init = true
token = "{secrets.token_hex(24)}"
tls_san = ["{state["ip"]}"]
peers = []
controllers = []
api_from = ["{state["me"]}", "{state["ip"]}"]
hardened = true
node_name = "{name}"
labels = [{lines}]

[address]
floating_ips = ["{state["ip"]}"]
UZ_BUNDLE
curl -fsSL --retry 5 -o /tmp/uzcoded {state["files"]}/uzcoded-x86_64
echo "{state["uzcoded"]}  /tmp/uzcoded" | sha256sum -c -
chmod 755 /tmp/uzcoded
/tmp/uzcoded setup
/usr/local/bin/uzcoded join /etc/uz/join.toml
rm -f /etc/uz/join.toml /tmp/uzcoded
"""
    # A key of the account, so Hetzner mails no password.
    keys = [k["id"] for k in hz_all("ssh_keys")][-1:]
    made = hz(
        "/servers",
        "POST",
        {
            "name": name,
            "server_type": kind,
            "image": "debian-13",
            "location": places[0],
            "ssh_keys": keys,
            "user_data": script,
            "labels": {LABEL: VALUE},
        },
    )["server"]
    ip = made["public_net"]["ipv4"]["ip"]
    say(f"made {name} ({ip})")

    def attached():
        hz(
            f"/floating_ips/{state['ip_id']}/actions/assign", "POST", {"server": made["id"]}
        )
        return True

    wait("the API's address is on it", attached, 120, 5)

    def kubeconfig():
        out = ssh(ip, "k3s kubectl config view --raw --flatten")
        if state["ip"] not in out:
            text = out.replace("127.0.0.1", state["ip"]).replace("default", CTX)
            KUBE.parent.mkdir(parents=True, exist_ok=True)
            KUBE.write_text(text)
            KUBE.chmod(0o600)
        return kubectl("get", "--raw", "/readyz").stdout == "ok"

    wait("the first controller's API", kubeconfig, 900)
    wait("its node is Ready", lambda: ready() == ["controllers"] or ready(), 300)
    uid = get("namespace", "kube-system")["metadata"]["uid"]
    state["cluster"] = uid
    save(state)
    # As the autoscaler labels its own.
    hz(
        f"/servers/{made['id']}",
        "PUT",
        {
            "labels": {
                LABEL: VALUE,
                "uzcode-cluster": uid,
                "uzcode-group": "controllers",
                "uzcode-template": template(group),
            }
        },
    )


def ssh(ip, command):
    return run(
        "ssh", "-F", "none", "-i", STATE / "login",
        "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8",
        f"root@{ip}", command, quiet=True,
    ).stdout  # fmt: skip


def ready():
    """The groups of the Ready nodes, sorted; a node not Ready is a `!`."""
    return sorted(
        n["metadata"]["labels"].get("uzcode.ai/group", "?")
        if any(
            c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"]
        )
        else "!" + n["metadata"]["name"]
        for n in get("nodes")["items"]
    )


def secret(namespace, name, data, kind="Opaque"):
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": kind,
        "metadata": {"name": name, "namespace": namespace},
        "stringData": data,
    }


def fill(state):
    """Its groups, the autoscaler, its snapshots' bucket and its kit."""
    config = HOME / ".config/uzcode/kube" / CTX
    config.mkdir(parents=True, exist_ok=True)
    (config / "groups.yaml").write_text(json.dumps({"groups": groups(state)}))
    bucket = {
        "provider": "upcloud",
        "region": REGION,
        "service": f"{NAME}-{state['run']}",
        "bucket": f"{NAME}-etcd",
        "endpoint": state["endpoint"],
        "keep_days": 7,
    }
    (config / "snapshots.yaml").write_text(json.dumps(bucket))
    say(run(BIN / "uz-kube-group", "apply").stdout.strip())
    out = run(
        BIN / "uz-kube-sync", "-y", "-t", "autoscaler",
        "-e", "autoscaler_image=gcr.io/distroless/static-debian12:nonroot",
    )  # fmt: skip
    say(out.stdout.strip().splitlines()[-1])
    mount = [{"name": "bin", "mountPath": "/autoscaler"}]
    fetch = {
        "name": "fetch",
        "image": "docker.io/curlimages/curl:8.17.0",
        "command": ["sh", "-c"],
        "args": [
            'curl -fsSL --retry 5 "$LINK" | gunzip > /autoscaler/run && chmod 755 /autoscaler/run'
        ],
        "env": [{"name": "LINK", "value": f"{state['files']}/uzcode-autoscaler.gz"}],
        "volumeMounts": mount,
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
        },
    }
    main = {
        "name": "autoscaler",
        "command": ["/autoscaler/run", "--no-volume-sweep"],
        "volumeMounts": mount,
    }
    spec = {
        "volumes": [{"name": "bin", "emptyDir": {}}],
        "initContainers": [fetch],
        "containers": [main],
    }
    patch = {"spec": {"template": {"spec": spec}}}
    kubectl("-n", "uz-autoscaler", "patch", "daemonset", "uz-autoscaler", "-p", json.dumps(patch))
    etcd = {
        "etcd-s3-endpoint": state["endpoint"],
        "etcd-s3-region": REGION,
        "etcd-s3-bucket": f"{NAME}-etcd",
        "etcd-s3-access-key": state["writer"][0],
        "etcd-s3-secret-key": state["writer"][1],
        "etcd-s3-retention": "0",
        "etcd-s3-timeout": "5m",
    }
    # The kit's keys, given a passphrase by a pinentry of its own.
    pin = STATE / "bin" / "pinentry"
    pin.parent.mkdir(exist_ok=True)
    pin.write_text(
        "#!/bin/sh\necho OK\nwhile read -r l; do\n"
        f"[ \"$l\" = GETPIN ] && echo 'D {secrets.token_hex(12)}'\necho OK\ndone\n"
    )
    pin.chmod(pin.stat().st_mode | stat.S_IXUSR)
    run(BIN / "uz-kube-kit", "keys", "--offline", STATE / "offline.key")
    text = (config / "kit/kit.yaml").read_text()
    recipients = re.findall(r"^- (age1\w+)$", text, re.M)
    assert len(recipients) == 2, text
    kit = bucket | {"bucket": f"{NAME}-kit", "keep_days": 30}
    (config / "kit/kit.yaml").write_text(json.dumps({"bucket": kit, "recipients": recipients}))
    apply(
        secret("kube-system", "uz-etcd-snapshots", etcd, "etcd.k3s.cattle.io/s3-config-secret"),
        secret(
            "uz-autoscaler",
            "recovery-kit",
            {
                "settings": json.dumps({"bucket": kit, "recipients": recipients}),
                "access-key": state["writer"][0],
                "secret-key": state["writer"][1],
            },
        ),
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "uzcoded", "namespace": "uz-autoscaler"},
            "data": {
                "version": "test",
                "base": state["files"],
                "SHA256SUMS": f"{state['uzcoded']}  uzcoded-x86_64\n",
            },
        },
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "orchard"}},
        secret("orchard", "apples", {"password": secrets.token_hex(16)}),
    )


def swept_off():
    """Whether the autoscaler here leaves volumes alone; nothing goes on
    until it says so."""
    logs = kubectl(
        "-n", "uz-autoscaler", "logs", "-l", "app.kubernetes.io/name=uz-autoscaler",
        "-c", "autoscaler", "--tail=-1", "--prefix",
    ).stdout  # fmt: skip
    pods = [
        p
        for p in get("-n", "uz-autoscaler", "pods")["items"]
        if p["status"]["phase"] == "Running"
    ]
    return bool(pods) and logs.count("leftover volumes are left alone") >= len(pods)


def whole():
    r = ready()
    return r == ["controllers"] * 3 + ["workers"] or r


def picture():
    """What has to come back."""
    held = {
        f"{s['metadata']['namespace']}/{s['metadata']['name']}": hashlib.sha256(
            json.dumps(s.get("data", {}), sort_keys=True).encode()
        ).hexdigest()
        for s in get("secrets", "-A")["items"]
        # One-hour join tokens, made and dropped by themselves.
        if not s["metadata"]["name"].startswith("bootstrap-token-")
    }
    return {
        "cluster": get("namespace", "kube-system")["metadata"]["uid"],
        "namespaces": sorted(n["metadata"]["name"] for n in get("namespaces")["items"]),
        "nodes": sorted(n["metadata"]["name"] for n in get("nodes")["items"]),
        "secrets": held,
    }


def ours(state):
    found = hz_all("servers", f"&label_selector={LABEL}={VALUE}")
    if state.get("cluster"):
        found += hz_all("servers", f"&label_selector=uzcode-cluster={state['cluster']}")
    return list({s["id"]: s for s in found}.values())


def restore(*args):
    env = {
        "UZ_ETCD_S3_READ_ACCESS_KEY": STATE_NOW["reader"][0],
        "UZ_ETCD_S3_READ_SECRET_KEY": STATE_NOW["reader"][1],
    }
    return run(
        BIN / "uz-kube-restore", "--key", STATE / "offline.key", *args,
        check=False, env=env, timeout=3600,
    )  # fmt: skip


STATE_NOW = {}


def test(state):
    STATE_NOW.update(state)
    before = picture()
    kubeconfig = KUBE.read_bytes()
    say(run(BIN / "uz-kube-snapshot", "now").stdout.strip())
    names = [n for n in s3_names(state, state["reader"], f"{NAME}-kit") if n.startswith("kit-")]
    newest = max(names, key=lambda n: int(n[4:-4]))
    kit = HOME / ".config/uzcode/kube" / CTX / "kit" / "cluster.age"
    kit.write_bytes(s3(state, state["reader"], "GET", f"/{NAME}-kit/{newest}"))

    def refuses(why):
        out = restore("--dry-run")
        say(f"{why}: exit {out.returncode}\n{out.stdout.strip()}")
        if not out.returncode or "still has a controller" not in out.stdout:
            raise RuntimeError(f"it doesn't refuse with {why}")

    refuses("every controller up")
    servers = ours(state)
    # Hetzner gives a freed address to the next server, and the worker would
    # find the new controller by luck. Kept, no new one has an old address.
    for s in servers:
        if s["name"].startswith("controllers-"):
            path = f"/primary_ips/{s['public_net']['ipv4']['id']}"
            hz(path, "PUT", {"auto_delete": False, "labels": {LABEL: VALUE}})
    left, *gone = [s for s in servers if s["name"].startswith("controllers-")]
    rest = [s for s in servers if not s["name"].startswith("controllers-")]
    for s in gone:
        hz(f"/servers/{s['id']}", "DELETE")
    say(f"deleted {', '.join(s['name'] for s in gone)}")
    refuses("one controller left")
    hz(f"/servers/{left['id']}", "DELETE")
    say(f"deleted {left['name']}, the last controller; the worker {rest[0]['name']} runs on")
    wait(
        "no controller is left",
        lambda: not [s for s in ours(state) if s["name"].startswith("controllers-")],
        120,
        5,
    )
    out = restore("--dry-run")
    say(out.stdout.strip())
    if out.returncode:
        raise RuntimeError("it doesn't restore with every controller gone")

    started = time.time()
    out = restore("--yes")
    say(f"uz kube restore: exit {out.returncode} after {int(time.time() - started)}s")
    print(out.stdout, flush=True)
    if out.returncode:
        raise RuntimeError("the restore failed")

    if KUBE.read_bytes() != kubeconfig:
        raise RuntimeError("the kubeconfig changed")
    wait("three controllers and the worker", whole, 1800)
    wait("no volume is swept", swept_off, 300)
    after = picture()
    wrong = []
    for what in ["cluster", "namespaces"]:
        if before[what] != after[what]:
            wrong.append(f"{what}: {before[what]} before, {after[what]} after")
    # What each node keeps for itself changes with the nodes, and so does the
    # API's certificate, which names every controller's address. The CA that
    # signs it doesn't, or the kubeconfig from before wouldn't work.
    own = [
        r"^kube-system/.*\.node-password\.k3s$",
        r"^kube-system/k3s-serving$",
        r"^uz-autoscaler/controller-join$",
    ]
    for name, digest in before["secrets"].items():
        if any(re.match(p, name) for p in own):
            continue
        if after["secrets"].get(name) != digest:
            wrong.append(f"Secret {name} is {'other' if name in after['secrets'] else 'gone'}")
    say(
        f"cluster {after['cluster']}; {len(after['namespaces'])} namespaces; "
        f"{len(before['secrets'])} Secrets before, {len(after['secrets'])} after; "
        f"nodes {', '.join(before['nodes'])} before, {', '.join(after['nodes'])} after"
    )
    if wrong:
        raise RuntimeError("not what it was: " + "; ".join(wrong))
    allowed = get("-n", "uz-autoscaler", "secret", "controller-join")["data"]
    for node, text in allowed.items():
        say(f"{node}'s API takes {json.loads(base64.b64decode(text))['api_from']}")
    say("PASSED: the same cluster is back, on the same kubeconfig")


def remember(state):
    for ids in state.get("baseline", {}).values():
        THEIRS.update(ids)


def clean(state):
    """Deletes what a run made, and nothing else."""
    global CLEANING
    CLEANING = True
    remember(state)
    quiet = 0
    # All at once and again: an autoscaler still running makes new ones.
    while quiet < 4:
        found = ours(state)
        for s in found:
            say(f"deleting {s['name']} ({s['id']})")
            hz(f"/servers/{s['id']}", "DELETE", ok404=True)
        quiet = 0 if found else quiet + 1
        time.sleep(8)
    for ip in hz_all("floating_ips", f"&label_selector={LABEL}={VALUE}"):
        # Not while Hetzner still counts it to the server just deleted.
        path = f"/floating_ips/{ip['id']}"
        wait(
            f"the Floating IP {ip['ip']} is deleted",
            lambda p=path: hz(p, "DELETE", ok404=True) is None or hz(p, ok404=True) is None,
            180,
            5,
        )
    for ip in hz_all("primary_ips", f"&label_selector={LABEL}={VALUE}"):
        say(f"deleting the address {ip['ip']}")
        hz(f"/primary_ips/{ip['id']}", "DELETE", ok404=True)
    for s in up("/object-storage-2"):
        if s["name"].startswith(f"{NAME}-"):
            say(f"deleting the object storage {s['name']}")
            base = f"/object-storage-2/{s['uuid']}"
            up(f"{base}?force=true", "DELETE", ok404=True)
            wait("it's gone", lambda b=base: up(b, ok404=True) is None, 900)
    if "baseline" in state:
        now = everything()
        for kind, had in state["baseline"].items():
            new = {k: v for k, v in now[kind].items() if k not in had}
            lost = {k: v for k, v in had.items() if k not in now[kind]}
            say(f"{kind}: {len(had)} before, {len(now[kind])} now; new {new}, gone {lost}")


def main():
    path = STATE / "state.json"
    state = json.loads(path.read_text()) if path.exists() else {}
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "clean":
        clean(state)
        shutil.rmtree(STATE, ignore_errors=True)
        return 0
    if command != "run":
        print(__doc__)
        return 2
    if state:
        print(f"{path} is there: `clean` first", file=sys.stderr)
        return 1
    HOME.mkdir(parents=True)
    STATE.chmod(0o700)
    (HOME / ".ssh").mkdir()
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", NAME, "-f", STATE / "login")
    shutil.copy(STATE / "login.pub", HOME / ".ssh/id_ed25519.pub")
    state |= {"run": secrets.token_hex(3), "baseline": everything()}
    remember(state)
    state["login"] = (STATE / "login.pub").read_text().strip()
    state["me"] = urllib.request.urlopen("https://api.ipify.org", timeout=20).read().decode()
    save(state)
    failed = None
    try:
        ip = hz(
            "/floating_ips",
            "POST",
            {
                "type": "ipv4",
                "home_location": "fsn1",
                "name": f"{NAME}-api",
                "labels": {LABEL: VALUE},
            },
        )["floating_ip"]
        state |= {"ip": ip["ip"], "ip_id": ip["id"]}
        save(state)
        storage(state)
        found(state)
        fill(state)
        wait("the autoscaler leaves volumes alone", swept_off, 420)
        wait("three controllers and a worker", whole, 2400)
        wait(
            "a kit in its bucket",
            lambda: any(
                n.startswith("kit-") for n in s3_names(state, state["reader"], f"{NAME}-kit")
            ),
            300,
        )
        # The kit after the last controller joined: one look a minute.
        time.sleep(90)
        test(state)
    except BaseException as e:  # noqa: BLE001
        failed = e
        say(f"FAILED: {e!r}")
        logs = kubectl(
            "-n", "uz-autoscaler", "logs", "-l", "app.kubernetes.io/name=uz-autoscaler",
            "--tail=25", "--prefix", check=False,
        )  # fmt: skip
        print(logs.stdout[-5000:], logs.stderr[-500:], flush=True)
        if os.environ.get("KEEP"):
            say("left as it is (KEEP): `clean` deletes it")
            return 1
    clean(state)
    shutil.rmtree(STATE, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
