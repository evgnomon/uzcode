# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Hetzner Cloud for the journey test, as much of its API as the uzcode API
calls (lib/cloud/src/hetzner.rs) to check a token, offer sizes, make a
server and delete it. scripts/e2e.sh points the API here with
UZCODE_AGENT_HETZNER_API_BASE. A server made with cloud-init user data that
runs the hosts install script boots as a fake_host.FakeHost registering
with the token in it, as the script would (`booted`, by name); deleting
the server stops it. `servers` is what there is, `events` what it was asked.
"""
import asyncio
import os
import re

from aiohttp import web

from fake_host import FakeHost

TOKEN = "e2e-hetzner-token"
TYPES = [
    {"name": "cx22", "cores": 2, "memory": 4.0, "disk": 40, "architecture": "x86", "deprecated": False,
     "prices": [{"location": "fsn1"}, {"location": "hel1"}]},
    {"name": "cax11", "cores": 2, "memory": 4.0, "disk": 40, "architecture": "arm", "deprecated": False,
     "prices": [{"location": "fsn1"}]},
    {"name": "cx32", "cores": 4, "memory": 8.0, "disk": 80, "architecture": "x86", "deprecated": False,
     "prices": [{"location": "fsn1"}]},
]


class FakeCloud:
    def __init__(self, api, port=int(os.environ.get("CLOUD_PORT", "8002"))):
        self.api, self.port = api, port
        self.servers, self.events, self.hosts, self.booted = {}, [], {}, {}
        self.runner = None
        self.next_id = 4700

    async def start(self):
        app = web.Application()
        app.router.add_get("/servers", self.list_servers)
        app.router.add_post("/servers", self.create)
        app.router.add_delete("/servers/{id}", self.delete)
        app.router.add_get("/locations", self.listing("locations", [{"name": "fsn1"}, {"name": "hel1"}]))
        app.router.add_get("/server_types", self.listing("server_types", TYPES))
        app.router.add_get("/images", self.listing("images", [{"name": "debian-13", "type": "system"}]))
        app.router.add_get("/ssh_keys", self.listing("ssh_keys", []))
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", self.port).start()

    async def stop(self):
        for task in self.hosts.values():
            task.cancel()
        await asyncio.gather(*self.hosts.values(), return_exceptions=True)
        await self.runner.cleanup()

    def authorized(self, request):
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            raise web.HTTPUnauthorized(text='{"error": {"code": "unauthorized", "message": "unable to authenticate"}}',
                                       content_type="application/json")

    def listing(self, key, items):
        async def handler(request):
            self.authorized(request)
            return web.json_response({key: items, "meta": {"pagination": {"next_page": None}}})
        return handler

    async def list_servers(self, request):
        self.authorized(request)
        return web.json_response({"servers": list(self.servers.values()), "meta": {"pagination": {"next_page": None}}})

    async def create(self, request):
        self.authorized(request)
        body = await request.json()
        self.next_id += 1
        sid = self.next_id
        server = {
            "id": sid, "name": body["name"], "status": "running", "labels": body.get("labels", {}),
            "server_type": {"name": body["server_type"]}, "location": {"name": body.get("location", "fsn1")},
            "public_net": {"ipv4": {"ip": f"198.51.100.{sid % 250}"}, "ipv6": {"ip": "2001:db8::/64"}},
            "created": "2026-12-21T10:00:00+00:00",
        }
        self.servers[sid] = server
        data = body.get("user_data", "")
        found = "/hosts/install" in data and re.search(r"UZ_HOST_NAME=(\S+) exec sh /run/uzcode-install.sh (\S+)", data)
        self.events.append(f"create {body['name']} {body['server_type']} {body.get('location')}" + (" host" if found else ""))
        if found:
            self.hosts[sid] = asyncio.create_task(self.boot(found.group(1), found.group(2)))
        return web.json_response({"server": server}, status=201)

    async def boot(self, name, token):
        """What cloud-init does with the user data: the install script, which registers the host."""
        await asyncio.sleep(1)
        self.booted[name] = FakeHost(self.api, name, bastion=False)
        await self.booted[name].run(token)

    async def delete(self, request):
        self.authorized(request)
        sid = int(request.match_info["id"])
        server = self.servers.pop(sid, None)
        self.events.append(f"delete {server['name'] if server else sid}")
        if sid in self.hosts:
            self.hosts.pop(sid).cancel()
        return web.json_response({"action": {"id": 1, "status": "success"}})
