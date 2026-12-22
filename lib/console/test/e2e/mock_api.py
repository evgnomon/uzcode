# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
A stand-in for lib/api on :8000, for the browser tests: an account, a
cluster with one workspace that can be stopped, started and joined by new
ones, tickets, and a fake shell on each socket that echoes and ends on
`exit`. GET /_log tells what it saw.
"""
import itertools
import json

from aiohttp import WSMsgType, web

ORIGIN = "http://localhost:8080"
tickets = itertools.count(1)
log = []


@web.middleware
async def cors(request, handler):
    if request.method == "OPTIONS":
        resp = web.Response()
    else:
        resp = await handler(request)
    resp.headers["Access-Control-Allow-Origin"] = ORIGIN
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Allow-Headers"] = "content-type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE"
    return resp


async def account(_):
    return web.json_response(
        {"user": {"email": "t@example.com", "username": "t"}, "billing": False, "subscription": None, "subscribed": False,
         "membership": {"state": "waived", "until": None}}
    )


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
app.router.add_get("/_log", get_log)
web.run_app(app, host="localhost", port=8000, print=None)
