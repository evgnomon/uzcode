# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
A stand-in for lib/api on :8000 (PORT), for the browser tests: an account, a
cluster with one workspace that can be stopped, started and joined by new
ones, tickets, a fake shell on each socket that echoes and ends on
`exit`, and a work package board with one package in each state that
moves as it's told. GET /_log tells what it saw; POST /_permissions sets
what the account holds, POST /_refuse has the next move refused with a
reason, POST /_take has drive take packages, POST /_hear says when
their uz were last heard of, POST /_need has packages need
what no running uz has, POST /_hold has them wait until a time, POST /_group puts packages in a project, under one
another and before one another, and POST /_board puts the
board back as it was. POST /_membership sets the account's membership, and
the price Stripe would name (null: paying is off); IAM's membership page
(lib/iam) is served here too, on that same account, and /_services stands
for the page services are offered on.
"""
import base64
import datetime
import hashlib
import itertools
import json
import os
from pathlib import Path

from aiohttp import WSMsgType, web

ORIGINS = [os.environ.get(name, default) for name, default in (("CONSOLE", "http://localhost:8080"), ("UNLINKED", ""), ("OWNED", ""))]
PORT = int(os.environ.get("PORT", "8000"))
tickets = itertools.count(1)
log = []


@web.middleware
async def cors(request, handler):
    if request.method == "OPTIONS":
        resp = web.Response()
    else:
        try:
            resp = await handler(request)
        except web.HTTPException as no:
            resp = web.Response(status=no.status, text=no.text, content_type=no.content_type)
    origin = request.headers.get("Origin")
    resp.headers["Access-Control-Allow-Origin"] = origin if origin in ORIGINS else ORIGINS[0]
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Allow-Headers"] = "content-type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE"
    return resp


WORK_OWNER = ["work.read", "work.propose", "work.approve", "work.plan", "work.answer", "work.accept"]
permissions = list(WORK_OWNER)
membership = {"state": "waived", "until": None}
price = None
IAM_PAGES = Path(__file__).parents[3] / "iam/src/server/pages"


async def account(_):
    return web.json_response(
        {"user": {"email": "t@example.com", "username": "t"}, "subscribed": membership["state"] == "paid",
         "membership": membership, "permissions": permissions, "billing": price is not None}
    )


async def set_membership(request):
    """{"state", "until", "price"}: the membership, and what Stripe says one costs."""
    global price
    said = await request.json()
    price = said.pop("price", None)
    membership.clear()
    membership.update(said)
    return web.Response(status=204)


async def membership_price(_):
    return web.json_response({"price": price})


def iam_page(name):
    async def send(_):
        if name != "index.html":
            return web.FileResponse(IAM_PAGES / name)
        # As lib/iam's routes/pages.rs fills it in.
        page = (IAM_PAGES / name).read_text()
        for mark, ours in (("site", "https://uzcode.ai"), ("site_name", "uzcode.ai"), ("software", "https://clusterlean.com/uzcode/")):
            page = page.replace("{{%s}}" % mark, ours)
        return web.Response(text=page, content_type="text/html")
    return send


async def services(_):
    return web.Response(text="Services on uzcode")


async def set_permissions(request):
    permissions[:] = await request.json()
    return web.Response(status=204)


ME, DRIVE = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"
AT = "2026-12-26T09:00:00Z"
packages = {}
events = {}
links = {}
sessions = {}
documents = {}
refusals = []
waits = {}


def package(n, title, state, priority, body="", drafted_with=None, repo="uzcode/uzcode"):
    key = f"WP-{n}"
    packages[key] = {"id": n, "key": key, "title": title, "body": body or f"Do {title}.", "repo": repo,
                     "state": state, "priority": priority, "created_by": ME, "approved_by": None, "approved_at": None,
                     "approved_sha": None, "drafted_with": drafted_with, "project": None, "part_of": None, "created_at": AT, "updated_at": AT,
                     "budget_ms": 7_200_000, "budget_tokens": None, "used_ms": 4_320_000, "used_tokens": 23_400_000,
                     "left_ms": 2_880_000, "left_tokens": None, "over_budget": None}
    events[key] = [event(key, "transition", ME, packages[key]["body"], None, state)]
    links[key] = []
    return packages[key]


def event(key, kind, actor, body, before, after, options=None):
    return {"id": sum(map(len, events.values())) + 1, "package_id": int(key[3:]), "kind": kind, "actor": actor,
            "body": body, "options": options, "from_state": before, "to_state": after, "at": AT}


def moved(key, kind, actor, body, to, options=None):
    p = packages[key]
    events[key].append(event(key, kind, actor, body, p["state"], to, options))
    p["state"] = to


def parts_of(key):
    """A package's parts, and theirs."""
    own = [p for p in packages.values() if p["part_of"] == key]
    return own + [part for p in own for part in parts_of(p["key"])]


def blockers_of(key):
    """The open packages a package waits for: what blocks it, and its parts."""
    if packages[key]["state"] in ("done", "dropped"):
        return []
    by = [p for p in packages.values() if p["state"] not in ("done", "dropped")
          and {"kind": "package", "target": key, "relation": "blocks"} in links[p["key"]]]
    return by + [p for p in packages.values() if p["part_of"] == key and p["state"] not in ("review", "done", "dropped")]


def in_projects():
    """The projects, those in one first, then each package on its own."""
    out = [{"key": "P-1", "title": "Pages load fast", "score": 7, "why": "score 7: priority 5, 2 days waited",
            "packages": [p["key"] for p in packages.values() if p["project"]], "closed": False}] if any(p["project"] for p in packages.values()) else []
    for p in packages.values():
        if not p["project"]:
            closed = p["state"] in ("done", "dropped")
            out.append({"key": None, "title": p["title"], "why": "finished" if closed else "nothing in it is approved yet",
                        "packages": [p["key"]], "closed": closed})
    return sorted(out, key=lambda g: g["closed"])


# Names one of each thing that becomes a link, and some HTML that mustn't.
NAMING = ("Follows WP-2 and uzcode/uzcode#259 (also #12), as of uzcode/uzcode@17e48a25aabb.\n"
          "<img src=x onerror=\"window.pwned=1\"> <a href=/x>no</a> See https://uzcode.ai/docs.")


# A picture of 4 by 3, and one that tries to run a script.
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAQAAAADCAIAAAA7ljmRAAAAEElEQVR4nGNQaHCAIwacHADLZwqBi/CadAAAAABJRU5ErkJggg==")
SVG = b"<svg xmlns='http://www.w3.org/2000/svg' width='8' height='6'><script>window.pwned = 1</script><rect width='8' height='6' fill='red'/></svg>"
REPORT = """# What we found

Go to [the numbers](#the-numbers) or [the runs](data/runs.html). **It works.**

![The chart](images/a%20chart.png)

![Drawn](drawn.svg)

## The numbers

| Run | Time |
| --- | ---: |
| one | 3 s |

- [x] read

<script>window.pwned = 1</script>

<img src=x onerror="window.pwned = 1"> <!-- a hidden word -->

[Click me](javascript:window.pwned=1) ![From elsewhere](https://example.com/spy.png)
"""


def deliver(key, body, files):
    """A document handed in by the package `key`."""
    kept = documents.setdefault(key, [])
    kept.append({"version": len(kept) + 1, "title": body.splitlines()[0].lstrip("# "), "worker": "dev-1", "created_at": AT,
                 "body": body, "contents": files})
    packages[key]["document"] = len(kept)


def deliveries(key):
    return [{k: d[k] for k in ("version", "title", "worker", "created_at")} for d in documents.get(key, [])]


def delivery(request):
    """The delivery a request names, or the API's no."""
    if "work.read" not in permissions:
        raise web.HTTPForbidden(text=json.dumps({"detail": "This needs the permission work.read.", "missing": "work.read"}), content_type="application/json")
    kept, n = documents.get(request.match_info["key"], []), int(request.match_info["version"])
    if not 1 <= n <= len(kept):
        raise web.HTTPNotFound(text=json.dumps({"detail": "There's no such document."}), content_type="application/json")
    return kept[n - 1]


KINDS = {"png": "image/png", "svg": "image/svg+xml"}


def kind(name):
    return KINDS.get(name.rsplit(".")[-1], "application/octet-stream")


async def work_document(request):
    d, key = delivery(request), request.match_info["key"]
    return web.json_response({**{k: v for k, v in d.items() if k != "contents"}, "key": key, "versions": deliveries(key),
                              "files": [{"name": n, "media_type": kind(n), "size": len(c)} for n, c in d["contents"].items()]})


async def work_document_file(request):
    name = request.match_info["name"]
    log.append(f"file {name}")
    return web.Response(body=delivery(request)["contents"][name], content_type=kind(name), headers={
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox", "x-content-type-options": "nosniff",
        "content-disposition": "attachment"})


def board():
    """The board as the tests find it: a package in each state."""
    for kept in (packages, events, links, sessions, documents, waits):
        kept.clear()
    package(1, "a proposal", "proposal", 0, "Line one.\nLine two, with ünïcode.", "a-model (openrouter)")
    package(2, "first in line", "backlog", 5)
    package(3, "second in line", "backlog", 1)
    package(4, "a question", "parked", 0)
    moved("WP-4", "decision", DRIVE, "Which way?", "parked", ["Left", "Right"])
    package(5, "handed in", "review", 0)
    moved("WP-5", "summary", DRIVE, "Did it all.", "review")
    links["WP-5"] = [{"kind": "commit", "target": "uzcode/uzcode@17e48a25aabbccdd", "relation": None},
                     {"kind": "forgejo_issue", "target": "uzcode/uzcode#223", "relation": None},
                     {"kind": "session", "target": "s-123", "relation": None}]
    # One session uz counted, with a subagent and a job, and one from before it did.
    sessions["WP-5"] = [
        {"key": "WP-5", "session": "s-122", "agent": "uz anthropic/claude-sonnet-5.5", "worker": None, "created_at": AT,
         "stats": {"ms": 60_000, "requests": 3, "tools": {"bash": {"calls": 4}}}},
        {"key": "WP-5", "session": "s-123", "agent": "uz anthropic/claude-opus-5.6", "worker": "dev-1", "created_at": AT,
         "stats": {"ms": 312_000, "model_ms": 200_000, "tool_ms": 100_000, "requests": 14, "input": 10_000,
                   "cached": 900_000, "written": 90_000, "output": 12_000,
                   "context": {"last": 90_000, "max": 130_000, "window": 1_000_000}, "compactions": 0,
                   "tools": {"bash": {"calls": 20, "failed": 2}, "task": {"calls": 1, "failed": 0}},
                   "jobs": {"background": 1, "outlived": 0, "killed": 1, "failed": 0, "at_once": 1},
                   "subagents": [{"kind": "explore", "model": "anthropic/claude-haiku-5.5", "failed": False, "ms": 40_000,
                                  "requests": 9, "input": 0, "cached": 250_000, "written": 50_000, "output": 3000,
                                  "context": {"last": 41_000, "max": 41_000}, "tools": {"grep": {"calls": 11, "failed": 0}}}]}}]
    package(6, "all done", "done", 0, NAMING)
    package(7, "also handed in", "review", 0)
    moved("WP-7", "summary", DRIVE, "Done as asked.", "review")
    # Two deliveries of a report: one with all a text may try, and its picture.
    deliver("WP-7", "# A first look\n\nNot much yet.", {})
    deliver("WP-7", REPORT, {"images/a chart.png": PNG, "drawn.svg": SVG, "data/runs.html": b"<script>window.pwned = 1</script>"})


board()


async def board_again(_):
    """The board and the log from the start again, for the next test."""
    board()
    log.clear()
    refusals.clear()
    return web.Response(status=204)


async def take(request):
    """Drive takes packages, each the uz it's said with: {"WP-2": "dev-1"}."""
    for key, worker in (await request.json()).items():
        moved(key, "transition", DRIVE, "", "in_progress")
        packages[key]["worker"] = events[key][-1]["worker"] = worker
    return web.Response(status=204)


async def hear(request):
    """When the uz on each package was last heard of, in minutes: {"WP-2": 1}; after five it's silent."""
    for key, minutes in (await request.json()).items():
        at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)
        packages[key].update(alive_at=at.isoformat(), silent=minutes > 5)
    return web.Response(status=204)


async def need(request):
    """A package needs what no running uz has: {"WP-2": ["kube:core"]}."""
    for key, needs in (await request.json()).items():
        packages[key].update(needs=needs)
        waits[key] = needs
    return web.Response(status=204)


async def fields(request):
    """Packages with these fields changed: {"WP-1": {"body": ""}}."""
    for key, changed in (await request.json()).items():
        packages[key].update(changed)
    return web.Response(status=204)


async def hold(request):
    """A package waits until a time: {"WP-2": ["2127-01-31T14:30:00Z", "a day off"]}."""
    for key, (until, what) in (await request.json()).items():
        packages[key].update(held_until=until, held_for=what)
    return web.Response(status=204)


async def group(request):
    """Packages in the project P-1, one a part of another, one blocking another, some moved: {"project": [], "part_of": {}, "blocks": {}, "backlog": [], "dropped": []}."""
    said = await request.json()
    for key in said.get("project", []):
        packages[key]["project"] = "P-1"
    for key, whole in said.get("part_of", {}).items():
        packages[key]["part_of"] = whole
    for key, held in said.get("blocks", {}).items():
        links[key].append({"kind": "package", "target": held, "relation": "blocks"})
    for state in ("backlog", "dropped"):
        for key in said.get(state, []):
            moved(key, "transition", ME, "", state)
    return web.Response(status=204)


async def refuse(request):
    """The next move is refused with the reason it's given."""
    refusals.append(await request.json())
    return web.Response(status=204)


# What today used, and the limit for a day.
today = {"day": "2026-12-31", "used_ms": 11_100_000, "used_tokens": 60_200_000, "limit_ms": None, "limit_tokens": None,
         "paused": False, "ends_at": "2027-01-01T00:00:00Z", "zone": "UTC"}


async def limit_day(request):
    body = await request.json()
    log.append(f"limit {body['ms']} {body['tokens']} {bool(body['zone'])}")
    today.update(limit_ms=body["ms"], limit_tokens=body["tokens"], paused=today["used_ms"] >= (body["ms"] or 1e15))
    return web.json_response(today)


async def work_list(_):
    return web.json_response({"day": today, "packages": sorted(packages.values(), key=lambda p: (-p["priority"], p["id"])),
                              "workers": [], "waits_for": waits, "projects": in_projects(),
                              "blocked_by": {key: [p["key"] for p in by] for key in packages if (by := blockers_of(key))}})


async def work_show(request):
    key = request.match_info["key"]
    if key not in packages:
        return web.json_response({"detail": f"There's no work package {key}."}, status=404)
    return web.json_response({**packages[key], "events": events[key], "links": links[key],
                              "sessions": sessions.get(key, []), "documents": deliveries(key),
                              "people": {ME: "t", DRIVE: "uz-drive"}, "waits_for": waits.get(key, []),
                              "parts": parts_of(key), "blockers": blockers_of(key),
                              "in_project": next(g for g in in_projects() if key in g["packages"])})


async def work_propose(request):
    body = await request.json()
    n = max(p["id"] for p in packages.values()) + 1
    log.append(f"propose {body['title']} {body['repo']}")
    title = body["title"] or body["body"].splitlines()[0]
    return web.json_response(package(n, title, "proposal", 0, body.get("body", ""), repo=body["repo"]), status=201)


async def work_move(request):
    key, act = request.match_info["key"], request.match_info["act"]
    body = await request.json() if request.can_read_body else {}
    p = packages[key]
    if refusals:
        log.append(f"refused {act} {key}")
        return web.json_response({"detail": refusals.pop()}, status=409)
    if act == "approve":
        log.append(f"approve {key} {body['sha']}")
        if body["sha"] != hashlib.sha256(p["body"].encode()).hexdigest():
            return web.json_response({"detail": "The body changed since you read it."}, status=409)
        p.update(approved_by=ME, approved_at=AT, approved_sha=body["sha"])
        for part in [q for q in parts_of(key) if q["state"] == "proposal"]:
            sha = body.get("parts", {}).get(part["key"])
            log.append(f"with {part['key']} {sha}")
            part.update(approved_by=ME, approved_at=AT, approved_sha=sha)
            moved(part["key"], "transition", ME, sha, "backlog")
            events[part["key"]][-1]["via"] = "console"
        moved(key, "transition", ME, body["sha"], "backlog")
        events[key][-1]["via"] = "console"
    elif act == "plan" and "needs" in body:
        log.append(f"needs {key} {' '.join(body['needs'])}")
        p["needs"] = body["needs"]
        waits.pop(key, None)
    elif act == "plan" and "held_until" in body:
        log.append(f"hold {key} {body['held_until']} {body.get('held_for', '')}")
        p.update(held_until=body["held_until"] or None, held_for=body.get("held_for"))
    elif act == "plan" and "budget" in body:
        budget = body["budget"]
        log.append(f"budget {key} {budget['ms']} {budget['tokens']}")
        p.update(budget_ms=budget["ms"], budget_tokens=budget["tokens"])
    elif act == "plan":
        log.append(f"plan {key} {body['priority']}")
        p["priority"] = body["priority"]
    elif act == "answer":
        log.append(f"answer {key} {body['answer']}")
        if p.get("asked_ahead"):
            question = [e["body"] for e in events[key] if e["kind"] == "decision"][-1]
            p.update(asked_ahead=False, approved_by=None, approved_at=None, approved_sha=None,
                     body=f"{p['body']}\n\nDrive asked: {question}\n\nThe answer: {body['answer']}")
            moved(key, "answer", ME, body["answer"], "proposal")
        else:
            moved(key, "answer", ME, body["answer"], "backlog")
    elif act == "comments":
        log.append(f"comment {key} {body['body']}")
        if p["state"] == "review":
            moved(key, "answer", ME, body["body"], "backlog")
        else:
            events[key].append(event(key, "comment", ME, body["body"], None, None))
    elif act == "accept":
        log.append(f"accept {key}")
        moved(key, "transition", ME, "", "done")
    elif act == "reopen":
        log.append(f"reopen {key} {body['notes']}")
        moved(key, "answer", ME, body["notes"], "backlog")
    elif act == "drop":
        log.append(f"drop {key} {body.get('reason', '')}")
        moved(key, "transition", ME, body.get("reason", ""), "dropped")
    return web.json_response(p)


def workspace(name, user, state):
    return {
        "name": name,
        "state": state,
        "user": user,
        "image": "x",
        "host_id": "h-1",
        "host_name": "box",
        "cluster_id": "c-1",
        "online": True,
        "connected": True,
        "last_seen_at": 0,
    }


# The workspaces by name; one starting runs from the second look on.
spaces = {"dev": workspace("dev", "t", "running")}
looks = {}


async def workspaces(_):
    for name, w in spaces.items():
        if w["state"] == "starting":
            looks[name] = looks.get(name, 0) + 1
            if looks[name] > 1:
                w["state"] = "running"
    cluster = {"cluster_id": "c-1", "host_id": "h-1", "host_name": "box", "online": True, "connected": True, "last_seen_at": 0}
    bastion = {"host_id": "b-1", "host_name": "gate", "online": True, "connected": True, "last_seen_at": 0}
    return web.json_response(
        {"workspaces": sorted(spaces.values(), key=lambda w: w["name"]), "clusters": [cluster], "bastions": [bastion]}
    )


async def make(request):
    name = request.match_info["ws"]
    user = (await request.json()).get("user", "")
    log.append(f"make {name} {user}")
    if name in spaces:
        return web.json_response({"detail": f"There's a workspace {name} on that cluster already."}, status=409)
    spaces[name] = workspace(name, user, "starting")
    looks[name] = 0
    return web.Response(status=201)


async def power(request):
    name, act = request.match_info["ws"], request.match_info["act"]
    log.append(f"{act} {name}")
    if name not in spaces:
        return web.json_response({"detail": "No such workspace on that host."}, status=404)
    spaces[name]["state"] = "stopped" if act == "stop" else "starting"
    looks[name] = 0
    return web.Response(status=204)


async def ticket(_):
    t = f"t{next(tickets)}"
    log.append(f"ticket {t}")
    return web.json_response({"ticket": t})


async def admin_ticket(request):
    t = f"a{next(tickets)}"
    log.append(f"admin ticket {t} {request.match_info['host']}")
    return web.json_response({"ticket": t})


async def shell(request):
    t = request.query.get("ticket")
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    log.append(f"open {t}")
    await ws.send_bytes(f"shell {t}\r\n$ ".encode())
    line = ""
    async for msg in ws:
        if msg.type != WSMsgType.TEXT:
            continue
        m = json.loads(msg.data)
        if m.get("type") == "resize":
            log.append(f"resize {t} {m.get('cols')}x{m.get('rows')}")
            continue
        if m.get("type") != "input":
            continue
        data = m["data"]
        log.append(f"input {t} {data!r}")
        await ws.send_bytes(data.replace("\r", "\r\n").encode())
        line += data
        if "\r" in line:
            if line.strip() == "exit":
                await ws.send_str(json.dumps({"type": "exit", "code": 0}))
                await ws.close()
                log.append(f"exit {t}")
                break
            line = ""
            await ws.send_bytes(b"$ ")
    log.append(f"closed {t}")
    return ws


async def get_log(_):
    return web.json_response(log)


app = web.Application(middlewares=[cors])
app.router.add_route("OPTIONS", "/{tail:.*}", lambda r: web.Response())
app.router.add_get("/account", account)
app.router.add_get("/workspaces", workspaces)
app.router.add_post("/workspaces/{host}/{ws}/shell", ticket)
app.router.add_post("/hosts/{host}/shell", admin_ticket)
app.router.add_post("/workspaces/{host}/{ws}/{act:stop|start}", power)
app.router.add_post("/workspaces/{host}/{ws}", make)
app.router.add_get("/workspaces/shell", shell)
app.router.add_get("/work", work_list)
app.router.add_post("/work", work_propose)
app.router.add_post("/work/limits", limit_day)
app.router.add_get("/work/{key}", work_show)
app.router.add_get("/work/{key}/documents/{version}", work_document)
app.router.add_get("/work/{key}/documents/{version}/files/{name:.+}", work_document_file)
app.router.add_post("/work/{key}/{act:approve|plan|answer|comments|accept|reopen|drop}", work_move)
app.router.add_get("/_log", get_log)
app.router.add_post("/_board", board_again)
app.router.add_post("/_refuse", refuse)
app.router.add_post("/_take", take)
app.router.add_post("/_need", need)
app.router.add_post("/_hold", hold)
app.router.add_post("/_hear", hear)
app.router.add_post("/_group", group)
app.router.add_post("/_fields", fields)
app.router.add_post("/_permissions", set_permissions)
app.router.add_post("/_membership", set_membership)
app.router.add_get("/_services", services)
app.router.add_get("/membership", iam_page("index.html"))
app.router.add_get("/billing/price", membership_price)
for name in ("app.js", "app.css", "logo.jpeg"):
    app.router.add_get(f"/{name}", iam_page(name))
web.run_app(app, host="localhost", port=PORT, print=None)
