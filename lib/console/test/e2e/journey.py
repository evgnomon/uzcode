# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
A new user's whole journey in the console, on a fresh browser profile,
against the real API and IAM built from this checkout (scripts/e2e.sh
starts them with their databases, and the console, and says where with
CONSOLE, API, IAM_URL, IAM_LOG and IAM): see the console's own IAM answer
and the API send logins to it, sign up and log in at IAM through
the console with the mailed code (read from IAM's log) and an
authenticator app they set up on the way, find the hosts page open in their 7-day trial, get a host by
its one command (fake_host.FakeHost runs it, or with E2E_HOST=real the
uzcoded of this checkout in a container, real_host.RealHost), which
runs workspaces as the page asks by default and says so while its
Kubernetes comes up, make a host at their cloud provider with their own
token (fake_cloud.FakeCloud is Hetzner) and close it again, see the empty
workspaces page wait for the cluster and offer a workspace once it's there,
make a workspace, work in its shell with
split panes, stop and start it, open the admin shell on the bastion
(which the real host records in its session logs), and close the
workspace. Once the fake host's cluster is up, they see its node
groups, their cost and what the autoscaler did, and rotate a node. As a
work owner, they propose a package on the board, approve it, read the
document it hands in, with its picture, and drop it,
each move under their name; without that role they get nothing of the document. In
the trial every page has a bar with the days left; once it's over, an
open hosts page says it needs hosts.list, the locked pages send them to
the account to upgrade, and their host still calls home. No page may
tell them to run `uz`.

On a live site (scripts/e2e_site.sh walks uzcode.ai every day) it's an
account that's kept, not a new one: E2E_USER, E2E_EMAIL and E2E_PASSWORD
say which, it signs up only with E2E_SIGNUP=1, and its mailed codes are read
from its mailbox over IMAP (mailbox.py: E2E_IMAP, E2E_MAIL_PASSWORD). The
codes a login takes come from its authenticator app (authenticator.py), whose
secret is E2E_APP_SECRET; without one it sets an app up, and leaves the
secret in the file E2E_APP_SECRET_FILE. The host is
one kept for it on this machine (E2E_HOST=kept, real_host.KeptHost). What
needs IAM's database or a stand-in cloud (an API key's 403, Forgejo's
access page, a host made at a provider, the trial running out) is left out
there.
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

from authenticator import App
from browser import browser, check, failures
from fake_cloud import TOKEN as CLOUD_TOKEN, FakeCloud
from fake_host import FakeHost
from mailbox import Mailbox
from real_host import KeptHost, RealHost

CONSOLE = os.environ.get("CONSOLE", "http://localhost:8081")
API = os.environ.get("API", "http://localhost:8001")
IAM_URL = os.environ.get("IAM_URL", "http://localhost:8101")
# On a live site: the account kept for it, and its mailbox.
SITE = bool(os.environ.get("E2E_EMAIL"))
SIGNUP = not SITE or os.environ.get("E2E_SIGNUP") == "1"
IAM_LOG = os.environ.get("IAM_LOG", "")
IAM = os.environ.get("IAM", "")
# The host: fake_host.py's stand-in, with "real" uzcoded from this
# checkout in a container (real_host.py), which takes minutes, or with
# "kept" the one kept on this machine for a live site.
HOST = os.environ.get("E2E_HOST", "fake")
APP = App(os.environ.get("E2E_APP_SECRET", ""))
APP_SECRET_FILE = os.environ.get("E2E_APP_SECRET_FILE", "")
CTRL, SHIFT = 2, 8
# A picture of one dot, in base64.
DOT = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNQaHAAAAGkAOGt06eBAAAAAElFTkSuQmCC"
TAG = os.urandom(3).hex()
if SITE:
    USER, EMAIL, PASSWORD = os.environ["E2E_USER"], os.environ["E2E_EMAIL"], os.environ["E2E_PASSWORD"]
    MAILBOX = Mailbox(os.environ["E2E_IMAP"], EMAIL, os.environ["E2E_MAIL_PASSWORD"])
else:
    USER, EMAIL, PASSWORD = f"e2e-{TAG}", f"e2e-{TAG}@example.com", f"a long password {TAG}"


async def soon(fn, timeout=15):
    """`fn()` once it is truthy, else its last value after `timeout` seconds."""
    end = asyncio.get_running_loop().time() + timeout
    while True:
        got = await fn()
        if got or asyncio.get_running_loop().time() > end:
            return got
        await asyncio.sleep(0.1)


def iam(*args):
    """`uz-iam iam ARGS...` on IAM's database: what the account holds."""
    subprocess.run([IAM, *args], check=True, stdout=subprocess.DEVNULL)


def api(method, path, key, body=None):
    """`method path` on the API with `key`, POSTing `body`: the status and the JSON answer."""
    data = json.dumps(body or {}).encode() if method == "POST" else None
    request = urllib.request.Request(API + path, method=method, headers={"x-api-key": key, "content-type": "application/json"}, data=data)
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


async def mailed(n):
    """The `n`th code IAM mailed EMAIL, from its log, or on a live site from
    its mailbox, which has to have it in the inbox."""
    if SITE:
        for _ in range(45):
            found = await asyncio.to_thread(MAILBOX.codes)
            if len(found) >= n:
                code, folder = found[n - 1]
                check("the code lands in the inbox", folder == "INBOX", folder)
                return code
            await asyncio.sleep(2)
        return None

    async def codes():
        with open(IAM_LOG, errors="replace") as f:
            found = re.findall(re.escape(f"mail to {EMAIL}: ") + r"(\d+) is your Clusterlean code", f.read())
        return found[n - 1] if len(found) >= n else None

    return await soon(codes, 10)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def first_hop(url):
    """Where `url` sends a browser, without going there: the status and the
    Location."""
    try:
        with urllib.request.build_opener(NoRedirect).open(url, timeout=10) as answer:
            return answer.status, answer.headers.get("location", "")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("location", "")


def own_iam():
    """The cluster's own IAM answers (#205): it's an issuer on its own name,
    and the API sends logins there, not to some other company's IAM."""
    try:
        with urllib.request.urlopen(f"{IAM_URL}/.well-known/openid-configuration", timeout=10) as answer:
            issuer = json.loads(answer.read()).get("issuer")
    except (urllib.error.URLError, ValueError) as e:
        issuer = repr(e)
    check("the cluster's own IAM answers, as the issuer on its own name", issuer == IAM_URL, lambda: f"{issuer} != {IAM_URL}")
    status, to = first_hop(f"{API}/auth/login")
    check("and the API sends logins to it", status in (302, 303, 307) and to.startswith(f"{IAM_URL}/oauth/authorize?"), lambda: f"{status} {to}")


async def main():
    if SITE:
        await asyncio.to_thread(MAILBOX.empty)
    await asyncio.to_thread(own_iam)
    async with browser(f"{CONSOLE}/signup" if SIGNUP else f"{CONSOLE}/login", cookie=False) as (cdp, _):
        page = lambda: cdp.js("location.pathname")
        has = lambda s: (lambda: cdp.js(f"document.body.innerText.includes({s!r})"))
        exists = lambda sel: (lambda: cdp.js(f"!!document.querySelector({sel!r})"))
        click = lambda sel: cdp.js(f"(() => {{ const e = document.querySelector({sel!r}); e?.click(); return !!e; }})()")
        button = lambda text, within="document": cdp.js(
            f"(() => {{ const b = [...({within}).querySelectorAll('button')].find(b => b.innerText.trim() === {text!r}); b?.click(); return !!b; }})()"
        )

        async def goto(path):
            await cdp("Page.navigate", url=CONSOLE + path)
            await soon(lambda: cdp.js(f"location.pathname === {path!r} && document.readyState === 'complete'"))

        async def fill(sel, text):
            await soon(exists(sel))
            await cdp.js(f"(() => {{ const e = document.querySelector({sel!r}); e.focus(); e.select(); }})()")
            await cdp.type(text)

        async def no_uz(where):
            text = await cdp.js("document.body.innerText")
            check(f"{where} tells nobody to run uz", not re.search(r"(^|\s)uz\s", text or ""), (re.search(r".{0,40}(^|\s)uz\s.{0,40}", text or "") or [""])[0])

        async def enter(text):
            await cdp.type(text)
            await cdp.key("Enter", "Enter", 0, "\r")

        async def focus_terminal():
            await cdp("Input.dispatchMouseEvent", type="mousePressed", x=700, y=450, button="left", clickCount=1)
            await cdp("Input.dispatchMouseEvent", type="mouseReleased", x=700, y=450, button="left", clickCount=1)

        async def groups(host):
            await goto("/groups")
            check("the groups page shows the cluster's groups", await soon(lambda: cdp.js("!!document.querySelector('[data-group=workers]')"), 20),
                  await cdp.js("document.body.innerText.slice(0, 600)"))
            check("with each node", await soon(lambda: cdp.js("!!document.querySelector('[data-node=e2e-w-1]')")))
            check("and what it costs now and this month", await soon(has("/h now")) and await soon(has("this month")))
            check("and what the autoscaler did", await soon(has("NodeCreated")))
            await no_uz("the groups page")
            check("a node offers Rotate", await click('[aria-label="Rotate e2e-w-1"]'))
            check("and asks first", await soon(lambda: click('[aria-label="Rotate e2e-w-1 now"]')))
            check("rotating goes to the host", await soon(lambda: host.saw("rotate", "workers", "e2e-w-1")), host.log)
            check("the page shows it being replaced and its successor coming", await soon(lambda: cdp.js(
                "(document.querySelector('[data-node=e2e-w-1]')?.innerText || '').includes('Replacing') && !!document.querySelector('[data-node=e2e-w-3]')"), 20),
                await cdp.js("document.querySelector('[data-group=workers]')?.innerText"))

        # Sign up, at IAM: the console's sign up goes there, the code comes
        # by mail, an authenticator app is set up, and it lands back on the
        # console's account page.
        # Once its page's script is there too, or a form would go out as a plain GET.
        at_iam = lambda section: cdp.js(f"location.origin === {IAM_URL!r} && document.readyState === 'complete' && document.querySelector('#{section}')?.hidden === false")
        on_console = lambda path: cdp.js(f"location.origin === {CONSOLE!r} && location.pathname === {path!r}")

        codes_mailed = 0

        async def mailed_code():
            """Types in the next code mailed."""
            nonlocal codes_mailed
            codes_mailed += 1
            code = await mailed(codes_mailed)
            check("a code is mailed", bool(code))
            await fill("#code input[name=code]", code or "")
            await button("Go on", "document.querySelector('#code')")

        async def set_up_app():
            """Sets up the authenticator app IAM's page shows. The secret
            and the recovery codes go off the page as soon as they're read:
            a failed run's screenshot is attached to an issue."""
            secret = await soon(lambda: cdp.js("document.querySelector('#appsetup [data-field=secret]').textContent"))
            drawn = await cdp.js("document.querySelector('#appsetup [data-field=qr] path').getAttribute('d')?.length > 1000")
            await cdp.js("(() => { const f = (n) => document.querySelector(`#appsetup [data-field=${n}]`); f('secret').textContent = ''; f('uri').href = '#'; f('qr').querySelector('path').removeAttribute('d'); })()")
            check("setting up an authenticator app shows its secret and a QR code", bool(secret) and bool(drawn))
            APP.secret = "".join((secret or "").split())
            await fill("#appsetup input[name=code]", await APP.code())
            await button("Turn it on", "document.querySelector('#appsetup')")
            shown = await soon(lambda: cdp.js("document.querySelectorAll('#recovery [data-field=codes] li').length"))
            await cdp.js("document.querySelector('#recovery [data-field=codes]').replaceChildren()")
            if shown and APP_SECRET_FILE:
                with open(APP_SECRET_FILE, "w") as f:
                    f.write(APP.secret)
            check("a first code of it turns it on, with ten recovery codes", shown == 10, str(shown))
            await button("I've saved them", "document.querySelector('#recovery')")

        async def log_in():
            """Logs in at IAM: the password, then the app's code. An account
            that has no app yet gets a code by mail, and sets one up: on the
            way in, or on its account page while IAM doesn't insist."""
            await cdp("Page.navigate", url=f"{CONSOLE}/login")
            check("the console's login is IAM's", await soon(lambda: at_iam("login"), 30 if SITE else 15), await cdp.js("location.href"))
            await fill("#login input[name=email]", EMAIL)
            await fill("#login input[name=password]", PASSWORD)
            await button("Log in", "document.querySelector('#login')")
            if APP.secret:
                check("logging in asks for the app's code", await soon(lambda: at_iam("appcode"), 30 if SITE else 15), await cdp.js("location.href"))
                await fill("#appcode input[name=code]", await APP.code())
                await button("Go on", "document.querySelector('#appcode')")
                check("the app's code logs in", await soon(lambda: on_console("/account"), 30 if SITE else 15), await cdp.js("location.href"))
                return
            check("without an app, logging in mails a code", await soon(lambda: at_iam("code")), await cdp.js("location.href"))
            await mailed_code()

            async def either():
                return await at_iam("appsetup") or await on_console("/account")

            await soon(either, 30 if SITE else 15)
            if await at_iam("appsetup"):
                await set_up_app()
                check("and logs in", await soon(lambda: on_console("/account"), 30 if SITE else 15), await cdp.js("location.href"))
                return
            await cdp("Page.navigate", url=f"{IAM_URL}/")
            await soon(lambda: at_iam("account"))
            await button("Set up your app", "document.querySelector('#account')")
            await soon(lambda: at_iam("appsetup"))
            await set_up_app()
            check("the account page says it's set up", await soon(lambda: cdp.js("document.querySelector('#account [data-field=app]').textContent.startsWith('Set up ')")))
            await cdp("Page.navigate", url=f"{CONSOLE}/account")
            await soon(lambda: on_console("/account"))

        if SIGNUP:
            check("the console's sign up is IAM's", await soon(lambda: at_iam("signup"), 30 if SITE else 15), await cdp.js("location.href"))
            await fill("#signup input[name=username]", USER)
            await fill("#signup input[name=email]", EMAIL)
            await fill("#signup input[name=password]", PASSWORD)
            await button("Sign up", "document.querySelector('#signup')")
            check("signing up mails a code", await soon(lambda: at_iam("code")), await cdp.js("location.href"))
            await mailed_code()

            async def setup_or_in():
                return await at_iam("appsetup") or await on_console("/account")

            await soon(setup_or_in, 30 if SITE else 15)
            if await at_iam("appsetup"):
                await set_up_app()
            check("the account is made, back on the console", await soon(lambda: on_console("/account"), 30 if SITE else 15), await cdp.js("location.href"))
        else:
            await log_in()
        check("the account page knows them", await soon(has(USER)))
        await no_uz("the account page")

        # Log out from the menu (out of IAM too, and back to the console),
        # then back in at IAM.
        await click('summary[aria-label="Menu"]')
        check("the menu logs out", await button("Log out", "document.querySelector('nav[aria-label=\"Site\"]')"))
        check("out of IAM too, and back home", await soon(lambda: on_console("/")), await cdp.js("location.href"))
        await log_in()

        # A call names its environment (ADR-0008): yours, by id or by name,
        # says what the old address does, and one you've no grant in is the
        # same 404 as one that isn't there. E2E_OTHERS names some that are.
        async def call(path):
            return await cdp.js(f"""fetch({json.dumps(API)} + {json.dumps(path)}, {{credentials: "include"}})
                .then(async (r) => ({{status: r.status, body: await r.json()}}))""")
        yours = (await call("/environments"))["body"].get("environments") or []
        check("you have an environment, and own it", len(yours) == 1 and yours[0]["roles"] == ["owner"], str(yours))
        hosts = await call("/hosts?limit=1")
        for named in filter(None, [yours[0]["id"], yours[0]["name"]]):
            there = await call(f"/environments/{named}/hosts?limit=1")
            check(f"the hosts in {named} are yours", there["status"] == 200 and there["body"]["total"] == hosts["body"]["total"], str(there))
        missing = [await call(f"/environments/{named}/hosts") for named in
                   ["00000000-0000-0000-0000-000000000000", "nobody-has-this", *os.environ.get("E2E_OTHERS", "").split()]]
        check(f"{len(missing)} you've no grant in aren't there", all(m == missing[0] and m["status"] == 404 for m in missing), str(missing))

        if not SITE:
            # An API key for registering hosts (#166): it enrolls a host, and
            # does nothing else.
            await goto("/account")
            keys = 'form[aria-label="New API key"]'
            check("the account page makes API keys", await soon(exists(keys)), await cdp.js("document.body.innerText.slice(0, 600)"))
            preset = await cdp.js("document.querySelector('#key-preset').value")
            check("the key form picks registering hosts first", preset == "register", str(preset))
            await fill("#key-label", "e2e laptop")
            await button("Make a key", f"document.querySelector('{keys}')")
            check("the new key is shown once", await soon(exists("[data-testid=new-api-key]")))
            key = (await cdp.js("document.querySelector('[data-testid=new-api-key]')?.innerText") or "").strip()
            check("and listed with what it may do", await soon(lambda: cdp.js(
                "[...document.querySelectorAll('[data-testid=api-key]')].some(li => li.innerText.includes('e2e laptop') && li.innerText.includes('hosts.enroll'))")))
            await no_uz("the account page")
            status, _ = await asyncio.to_thread(api, "POST", "/hosts/enrollments", key)
            check("the key enrolls a host", status == 200, str(status))
            status, body = await asyncio.to_thread(api, "GET", "/servers", key)
            check("and gets 403 naming servers.list on the servers", status == 403 and body.get("missing") == "servers.list", f"{status} {body}")

            # A passkey for the clusters' admin tokens (#152): made here, and
            # listed for `uz kube group passkeys` by its public half.
            await goto("/account")
            # Chromium's virtual authenticator for it: one on this machine.
            await cdp("WebAuthn.enable")
            authenticator = (await cdp("WebAuthn.addVirtualAuthenticator", options={
                "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True,
            }))["authenticatorId"]
            made = 'form[aria-label="New admin passkey"]'
            # Its button waits for the passkeys there are, which it must not make again.
            check("the account page makes admin passkeys", await soon(exists(f"{made} button[type=submit]:not(:disabled)")), await cdp.js("document.body.innerText.slice(0, 800)"))
            await fill("#passkey-name", "e2e laptop")
            await button("Make a passkey", f"document.querySelector('{made}')")
            check("the new passkey is listed", await soon(lambda: cdp.js(
                "[...document.querySelectorAll('[data-testid=admin-passkey]')].some(li => li.innerText.includes('e2e laptop'))")),
                await cdp.js("document.body.innerText.slice(0, 1200)"))
            # The cluster's signer takes it as `uz kube group passkeys` would deliver it.
            held = (await cdp("WebAuthn.getCredentials", authenticatorId=authenticator))["credentials"]
            admin_passkeys = [c["credentialId"].replace("+", "-").replace("/", "_").rstrip("=") for c in held]
            check("the passkey is on the authenticator", len(admin_passkeys) == 1, str(held))

            # Logging in to Forgejo needs login.forgejo (#167), which a trial
            # doesn't give: IAM says what's needed, and Forgejo gets no code.
            forgejo = "http://git.e2e.test/user/oauth2/uzcode/callback"
            authorize = f"{IAM_URL}/oauth/authorize?" + urllib.parse.urlencode({
                "response_type": "code", "client_id": "forgejo", "redirect_uri": forgejo,
                "scope": "openid email profile", "state": "e2e",
            })
            await cdp("Page.navigate", url=authorize)
            check("logging in to Forgejo without login.forgejo lands on IAM's access page",
                  await soon(lambda: at_iam("access")), await cdp.js("location.href"))
            check("which names what's needed and for where",
                  await soon(lambda: cdp.js("document.body.innerText.includes('login.forgejo') && document.body.innerText.includes('git.e2e.test')")),
                  await cdp.js("document.body.innerText.slice(0, 600)"))
            await no_uz("the access page")

        # A new account is a member for its 7-day trial (#165): it gets a host.
        # Get a host: the hosts page gives one command, and the host it's run on shows up.
        # On a live site the host is kept from the runs before: the command
        # only runs when it isn't registered: it's new, or it was removed from
        # the page (a walk from another machine puts its own there). The one
        # that's listed is removed first.
        await goto("/hosts")
        host = RealHost(API) if HOST == "real" else KeptHost(API) if HOST == "kept" else FakeHost(API)
        if not SITE:
            host.admin_passkeys = admin_passkeys
        if HOST == "kept":
            await host.ready()
        row = lambda name: f"[...document.querySelectorAll('li > button[aria-expanded]')].find(b => b.innerText.includes({name!r}))"
        if HOST == "kept" and host.installs:
            await soon(lambda: cdp.js("!document.body.innerText.includes('Loading')"), 10)
            lost = False
            for _ in range(5):
                if not await soon(lambda: cdp.js(f"!!{row('e2e-box')}"), 5):
                    break
                lost = True
                await cdp.js(f"(() => {{ const b = {row('e2e-box')}; if (b.getAttribute('aria-expanded') !== 'true') b.click(); }})()")
                check("the lost host before it offers Remove", await soon(lambda: button("Remove")))
                check("and asks first", await soon(lambda: button("Remove it for good")))
                await soon(lambda: cdp.js(f"!{row('e2e-box')}"), 20)
            if lost:
                check("the lost host before it is gone from the page", await cdp.js(f"!{row('e2e-box')}"))
                # Read anew, so the page knows its cluster went with it.
                await goto("/hosts")
        found = None
        if host.installs:
            # With hosts there already, the command is behind "Add a machine of your own".
            await soon(lambda: cdp.js("document.querySelectorAll('details, input[name=run-workspaces]').length > 0"), 20)
            await cdp.js("[...document.querySelectorAll('details')].forEach(d => { if (d.querySelector('summary')?.innerText.includes('Add a machine of your own')) d.open = true; })")
            found = await soon(lambda: cdp.js(r"(document.body.innerText.match(/curl -fsSL (\S+)\/hosts\/install \| sh -s ([A-Za-z0-9._-]+)/) || []).slice(1)"), 20)
            check("the hosts page gives the command", bool(found) and found[0] == API, str(found))
            await no_uz("the hosts page")
            ticked = "document.querySelector('input[name=run-workspaces]')?.checked"
            check("with no cluster yet, it runs workspaces by default", await cdp.js(ticked) is True, str(await cdp.js(ticked)))
        running = asyncio.create_task(host.run(found[1] if found else ""))
        # How long its quick parts may take, and its slow ones (k3s, a pod).
        quick, wait = 15 * host.slow, host.patience

        async def ran(where, text):
            """The shell (its PID) in `where` that wrote `text`."""
            return next((pid for pid, said in (await host.typed(where)).items() if text in said), None)

        async def opened(where, n):
            nonlocal shells
            shells = await host.shells_in(where)
            return shells == n

        shells = 0

        if host.installs:
            check("the host registers with it and connects", await soon(lambda: host.saw("connected"), 4 * quick), host.log)
            check("its token asks for a cluster of its own", await soon(lambda: host.saw("registered for a cluster"), quick), host.log)
        check("the page lists it", await soon(has("e2e-box"), 20))
        # The real host's k3s may be up by now: it's quick on a fast line.
        kube = "[data-kube=coming]" if host.held else "[data-kube=coming], [data-kube=up]"
        check("and says its Kubernetes is coming up" + ("" if host.held else ", or up"), await soon(lambda: cdp.js(f"!!document.querySelector({kube!r})"), 20),
              await cdp.js("[...document.querySelectorAll('[data-kube]')].map(e => e.dataset.kube + ': ' + e.innerText).join('; ')"))

        if not SITE:
            # A host made at their cloud provider, with their own token, then closed.
            # The sizes and cities are a catalog everyone shares, empty on this new
            # deployment, and filling it is staff's (catalog.sync): they're staff
            # for this part, as Hamed is.
            iam("grant", EMAIL, "group", "staff")
            cloud = FakeCloud(API)
            await cloud.start()
            staff_key = None
            try:
                check("the hosts page offers a new host", await soon(lambda: button("New host")))
                tokens = 'form[aria-label="Your provider token"]'
                check("it asks for their provider token", await soon(exists(tokens)))
                await no_uz("the provider token form")
                check("it says we can decrypt the token, with the privacy notice a click away",
                      await cdp.js(f"(f => f.innerText.includes('we can decrypt it') && !!f.querySelector('a[href=\"/privacy\"]'))(document.querySelector('{tokens}'))"))
                await fill(f"{tokens} input[type=password]", CLOUD_TOKEN)
                await button("Use this token", f"document.querySelector('{tokens}')")
                # Staff powers come only after a passkey touch at IAM (#186):
                # syncing the catalog sends them to add one and touch it, with
                # Chromium's virtual authenticator for the security key, and
                # back to the hosts page, whose provider token is kept.
                await cdp("WebAuthn.enable")
                staff_key = (await cdp("WebAuthn.addVirtualAuthenticator", options={
                    "protocol": "ctap2", "transport": "usb", "hasResidentKey": False,
                    "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}))["authenticatorId"]
                check("staff are sent to touch a passkey first", await soon(lambda: at_iam("passkey"), 20), await cdp.js("location.href"))
                await click("#passkey-go")
                check("they add one", await soon(lambda: cdp.js("document.querySelector('#passkey-go')?.innerText === 'Touch it'"), 15),
                      await cdp.js("document.body.innerText.slice(0, 400)"))
                await click("#passkey-go")
                check("a touch brings them back to the hosts page", await soon(lambda: on_console("/hosts"), 20), await cdp.js("location.href"))
                check("which offers a new host again", await soon(lambda: button("New host")))
                form = 'form[aria-label="New host"]'
                check("the token is taken and sizes offered", await soon(exists(f"{form} select[aria-label=Size]"), 20), await cdp.js("document.body.innerText.slice(0, 400)"))
                size = await cdp.js(f"document.querySelector('{form} select[aria-label=Size]').selectedOptions[0]?.innerText")
                check("the smallest x86 size comes first", size == "2 vCPU · 4 GB · 40 GB disk", size)
                box = await cdp.js(f"document.querySelector('{form} input').value")
                check("the new host has a name", bool(box), box)
                check("it runs workspaces by default, with no cluster yet", await cdp.js(f"document.querySelector('{form} input[name=run-workspaces]')?.checked") is True)
                await cdp.js(f"[...document.querySelectorAll('{form} button')].find(b => b.innerText.startsWith('Make'))?.click()")
                check("the provider makes a server that installs the daemon on its first boot",
                      await soon(lambda: asyncio.sleep(0, f"create {box} cx22 fsn1 host" in cloud.events), 10), str(cloud.events))
                row = f"[...document.querySelectorAll('li > button[aria-expanded]')].find(b => b.innerText.includes({box!r}))"
                check("it calls home and is listed as a host", await soon(lambda: cdp.js(f"!!{row}"), 40), await cdp.js("document.body.innerText.slice(0, 600)"))
                booted = cloud.booted.get(box)
                check("its token asks for a cluster of its own", bool(booted) and "registered for a cluster" in booted.events, str(booted and booted.events))
                await no_uz("the hosts page")
                await cdp.js(f"{row}.click()")
                check("it offers to close it", await soon(lambda: button("Close")))
                check("and asks first", await soon(lambda: button(f"Close {box} for good")))
                check("closing it deletes the server", await soon(lambda: asyncio.sleep(0, f"delete {box}" in cloud.events), 20), str(cloud.events))
                check("and it's gone from the page", await soon(lambda: cdp.js(f"!{row} && !document.body.innerText.includes({box!r})"), 40))
            finally:
                await cloud.stop()
                iam("revoke", EMAIL, "group", "staff")
                # The security key goes again: with two authenticators,
                # Chromium asks both for the admin shell's touch below, and
                # this one, without the admin passkey, has it wait on a
                # choice nobody makes in headless.
                if staff_key:
                    await cdp("WebAuthn.removeVirtualAuthenticator", authenticatorId=staff_key)

        # The workspaces page waits for its cluster, and offers a workspace once it's there.
        await goto("/workspaces")
        coming = has("e2e-box is setting up Kubernetes")
        offered = lambda: cdp.js("[...document.querySelectorAll('button')].some(b => b.innerText.trim() === 'New workspace')")

        async def coming_or_there():
            return await coming() or await offered()

        # The real host brings k3s up as it likes, which may be done by now.
        check("the workspaces page says the cluster is on its way", await soon(coming if host.held else coming_or_there, 20 if host.held else wait),
              await cdp.js("document.body.innerText.slice(0, 600)"))
        await no_uz("the empty workspaces page")
        await host.come_up()
        check("once k3s is up, a new workspace is offered by itself", await soon(offered, wait), host.log)

        # Workspaces an earlier run left (it broke before closing its own)
        # are closed first, so they don't pile up on the kept host.
        if SITE:
            left = await cdp.js("[...document.querySelectorAll('[aria-label^=\"Close the workspace \"]')].map(b => b.getAttribute('aria-label').slice(20))") or []
            for old in left:
                await click(f'[aria-label="Close the workspace {old}"]')
                group = f"document.querySelector('[role=\"group\"][aria-label=\"Close {old}\"]')"
                await soon(lambda: cdp.js(f"!!{group}"))
                await button(f"Close {old}", group)
                check(f"{old}, left by an earlier run, is closed",
                      await soon(lambda: cdp.js(f"!document.querySelector('[aria-label=\"Close the workspace {old}\"]')"), 60))

        # The node groups: each node, what it costs, and a rotation. The
        # real host's one-node cluster has no group to show.
        if host.groups:
            await groups(host)
        await goto("/workspaces")

        # Make a workspace on it.
        check("the bastion is offered", await soon(has("on e2e-box, recorded")))
        await button("New workspace")
        form = 'form[aria-label="New workspace"]'
        name = await soon(lambda: cdp.js(f"document.querySelector('{form} input')?.value"))
        user = await cdp.js(f"document.querySelectorAll('{form} input')[1]?.value")
        check("the new workspace has a name and you as its user", bool(name) and bool(user), f"{name} {user}")
        await cdp.js(f"[...document.querySelectorAll('{form} button')].find(b => b.innerText.startsWith('Make'))?.click()")
        check("making it goes to the host", await soon(lambda: host.saw("make", name, user), quick), host.log)
        shell_button = f'button[title^="A shell in {name},"]'
        check("it comes up by itself", await soon(lambda: cdp.js(f"document.querySelector({shell_button!r})?.disabled === false"), wait), host.log)
        await no_uz("the workspaces page")

        # Its shell, then split into a second pane with a shell of its own.
        # Each shell leaves what it's told in a file named by its PID.
        await click(shell_button)
        panes = lambda: cdp.js("document.querySelectorAll('.pane').length")
        check("a shell opens in it", await soon(lambda: opened(name, 1), quick), lambda: f"{shells} shells; {host.log()}")
        await soon(lambda: cdp.js("!document.body.innerText.includes('Loading the terminal')"))
        await asyncio.sleep(1 * host.slow)
        await focus_terminal()
        await enter(f"echo e2e-{TAG}-$((6*7)) | tee -a ~/.e2e-$$")
        first = await soon(lambda: ran(name, f"e2e-{TAG}-42"), quick)
        check("what's typed runs in the workspace's shell", bool(first), str(await host.typed(name)))
        await cdp.key("KeyO", "O", CTRL | SHIFT)
        check("Ctrl+Shift+O splits it", await soon(lambda: cdp.js("document.querySelectorAll('.pane').length === 2")))
        check("the new pane opens a shell of its own", await soon(lambda: opened(name, 2), quick), lambda: f"{shells} shells; {host.log()}")
        await asyncio.sleep(1 * host.slow)
        await enter(f"echo pane-{TAG}-$((1+1)) | tee -a ~/.e2e-$$")
        second = await soon(lambda: ran(name, f"pane-{TAG}-2"), quick)
        check("typing goes to the new pane's shell", bool(second), str(await host.typed(name)))
        check("and not the first's", second != first, f"{first} {second}")
        await enter("exit")
        check("exiting its shell closes the pane", await soon(lambda: cdp.js("document.querySelectorAll('.pane').length === 1")), str(await panes()))

        # Stop and start it from the bar's list.
        async def picker():
            if not await cdp.js(f"!!document.querySelector('[aria-label=\"Stop the workspace {name}\"], [aria-label=\"Start the workspace {name}\"]')"):
                await click('[aria-label="New shell"]')

        await picker()
        check("the list offers Stop", await click(f'[aria-label="Stop the workspace {name}"]'))
        check("stopping goes to the host", await soon(lambda: host.saw("stop", name), quick), host.log)
        check("it says it's stopped", await soon(has("Stopped. Start it for a shell."), 20 * host.slow))
        await picker()
        check("and offers Start", await click(f'[aria-label="Start the workspace {name}"]'))
        check("starting goes to the host", await soon(lambda: host.saw("start", name), quick), host.log)
        check("it runs again", await soon(lambda: cdp.js(f"document.querySelector({shell_button!r})?.disabled === false"), wait))

        # The admin shell on the bastion, as this account.
        await picker()
        check("the bastion's admin shell is offered", await click('button[title^="An admin shell on e2e-box"]'))
        check("it opens on the host as you", await soon(lambda: host.saw("admin", EMAIL), quick), host.log)
        if HOST == "fake":
            check("its kubectl has the token the cluster signed for the passkey's touch",
                  await soon(lambda: host.saw("kube", "token", "e2e-kube-token"), quick), host.log)
        await asyncio.sleep(2)
        await focus_terminal()
        await enter(f"echo admin-{TAG}-$((2+3)) | tee -a ~/.e2e-$$")
        check("what's typed runs in the admin shell", await soon(lambda: ran("admin", f"admin-{TAG}-5"), quick), str(await host.typed("admin")))
        if host.records:
            check("and it's in the bastion's session logs, with who opened it", await soon(lambda: host.recorded(EMAIL, f"admin-{TAG}-5"), quick), host.log)

        # Close the workspace.
        await picker()
        check("the list offers Close", await click(f'[aria-label="Close the workspace {name}"]'))
        asked = f"document.querySelector('[role=\"group\"][aria-label=\"Close {name}\"]')"
        check("it asks first", await soon(lambda: cdp.js(f"!!{asked}")))
        await button(f"Close {name}", asked)
        check("closing goes to the host", await soon(lambda: host.saw("close", name), quick), host.log)
        check("it's gone from the list", await soon(lambda: cdp.js(f"!document.querySelector({shell_button!r})"), 20 * host.slow))
        await no_uz("the workspaces page")

        # In the trial, every page has the bar with the days left and Upgrade (#168).
        await goto("/hosts")
        check("leaving with the admin shell open asks first", "beforeunload" in cdp.dialogs, str(cdp.dialogs))
        if not SITE:
            bar = "document.querySelector('[data-testid=trial-bar]')"
            check("in the trial, the bar says the days left and offers Upgrade",
                  await soon(lambda: cdp.js(f"/7 days left in your trial/.test({bar}?.innerText ?? '') && !!{bar}.querySelector('a[href=\"/account?upgrade=1\"]')")),
                  str(await cdp.js(f"{bar}?.innerText")))

            # The work packages board (#223): not in the menu without work.read;
            # as a work owner, a package proposed and approved here, each move
            # under their name, then dropped.
            check("without work.read, the menu has no board", not await cdp.js("!!document.querySelector('nav[aria-label=Site] a[href=\"/work\"]')"))
            iam("grant", EMAIL, "role", "work-owner")
            await goto("/work?view=result")
            check("a work owner sees the board", await soon(has("No packages yet.")), await cdp.js("document.body.innerText.slice(0, 400)"))
            await goto("/work")
            check("and its columns", await soon(lambda: cdp.js("document.querySelectorAll('[data-column]').length === 7")),
                  await cdp.js("document.body.innerText.slice(0, 400)"))
            check("and may propose", await soon(lambda: button("Propose a package")))
            proposal = 'form[aria-label="Propose a package"]'
            check("its title and repository show when asked for", await soon(lambda: button("Title and repository (optional)")))
            await soon(lambda: cdp.js(f"!!document.querySelector('{proposal} input[list]')"))
            await fill(f"{proposal} input", f"e2e package {TAG}")
            await fill(f"{proposal} input[list]", "uzcode/e2e")
            await fill(f"{proposal} input[list=work-projects]", "The journey ends well")
            await fill(f"{proposal} textarea", "Walk the board.")
            await button("Propose it", f"document.querySelector('{proposal}')")
            check("the proposal gets its page", await soon(lambda: cdp.js("document.querySelector('[data-package]')?.dataset.state === 'proposal'")),
                  await cdp.js("document.body.innerText.slice(0, 400)"))
            check("proposed under their name", await soon(has(f"{USER} proposed it")))
            check("for its result", await soon(has("For The journey ends well (nothing in it is approved yet)")), await cdp.js("document.body.innerText.slice(0, 400)"))
            key = await cdp.js("document.querySelector('[data-package]').dataset.package")
            await soon(lambda: button("Approve…"))
            check("Approve shows the whole body and its sha256", await soon(lambda: cdp.js(
                "((d) => !!d && d.innerText.includes('Walk the board.') && /^[0-9a-f]{64}$/.test(d.querySelector('[data-testid=sha]')?.innerText ?? ''))(document.querySelector('dialog[open]'))")))
            check("then approves the body as it reads", await soon(lambda: button(f"Approve {key} as it reads")))
            check("it's in the backlog, approved by them", await soon(lambda: cdp.js("document.querySelector('[data-package]')?.dataset.state === 'backlog'"))
                  and await soon(has(f"Approved by {USER}")), await cdp.js("document.body.innerText.slice(0, 600)"))
            check("the log says it was on the console", await soon(has(f"{USER} approved it on the console")))
            check("the page says why it's its turn", await soon(has("(score 0: priority 0, 0 days waited)")), await cdp.js("document.body.innerText.slice(0, 400)"))

            # Drive hands in a document on it (WP-145): a page with its picture,
            # for whoever may read the package and nobody else.
            drive = await cdp.js(f"fetch('{API}/work/drive-key', {{method: 'POST', credentials: 'include'}}).then(r => r.json()).then(k => k.api_key)")
            check("drive gets its key", bool(drive))
            status, taken = await asyncio.to_thread(api, "POST", "/work/next", drive, {"has": []})
            check("and takes the package", status == 200 and taken.get("key") == key, f"{status} {taken}")
            status, handed = await asyncio.to_thread(api, "POST", f"/work/{key}/documents", drive, {
                "body": "# What the journey found\n\nAll **well**.\n\n![The picture](images/a%20dot.png)\n\n<script>window.pwned = 1</script>",
                "files": [{"name": "images/a dot.png", "content": DOT}]})
            check("it hands in a document with a picture", status == 201 and handed.get("version") == 1, f"{status} {handed}")
            await goto("/work")
            check("the board links to it", await soon(lambda: click(f"[data-package={key}] [data-testid=document]")))
            check("it's a page to read", await soon(lambda: cdp.js("document.querySelector('.document h1')?.innerText === 'What the journey found'")),
                  await cdp.js("document.body.innerText.slice(0, 600)"))
            check("its picture shows", await soon(lambda: cdp.js("(i => !!i && i.complete && i.naturalWidth === 1)(document.querySelector('.document img'))")))
            check("a script in it is only text", await cdp.js("window.pwned === undefined && document.querySelector('.document').innerText.includes('<script>')"))
            at_document = await cdp.js("location.pathname + location.search")
            picture = f"{API}/work/{key}/documents/1/files/images/a%20dot.png"
            fetched = lambda with_cookie: cdp.js(f"fetch({picture!r}, {{credentials: '{"include" if with_cookie else "omit"}'}}).then(r => r.status)")
            check("nobody logged in gets a 401 for its picture", await fetched(False) == 401)
            iam("revoke", EMAIL, "role", "work-owner")
            await cdp("Page.navigate", url=CONSOLE + at_document)
            check("without work.read the document is refused", await soon(lambda: cdp.js("!!document.querySelector('[data-missing=\"work.read\"]') && !document.querySelector('.document')")),
                  await cdp.js("document.body.innerText.slice(0, 400)"))
            check("and its picture is a 403", await fetched(True) == 403)
            iam("grant", EMAIL, "role", "work-owner")
            await cdp("Page.navigate", url=f"{CONSOLE}/work?wp={key}")
            check("its page lists the document", await soon(lambda: cdp.js("document.querySelector('section[aria-label=Documents] a')?.innerText.trim() === 'What the journey found'")))

            check("drop asks why", await soon(lambda: button("Drop…")))
            await fill('form[aria-label="Drop"] input', "only a test")
            await soon(lambda: button(f"Drop {key}", "document.querySelector('form[aria-label=Drop]')"))
            check("and drops it, the log saying who", await soon(lambda: cdp.js("document.querySelector('[data-package]')?.dataset.state === 'dropped'"))
                  and await soon(has(f"{USER} dropped it")), await cdp.js("document.body.innerText.slice(0, 800)"))
            await no_uz("the work packages board")
            await goto("/hosts")

            # The trial is over (moved to the past): a page still open says what's
            # missing, the locked pages send to the account to upgrade, and the
            # host still calls home and holds its relay socket.
            iam("grant", EMAIL, "role", "member", "--until", "2000-01-01")
            await fill('input[aria-label="Search hosts"]', "e2e")
            check("once the trial is over, the open hosts page says it needs hosts.list",
                  await soon(lambda: cdp.js("!!document.querySelector('[data-missing=\"hosts.list\"]')")),
                  await cdp.js("document.body.innerText.slice(0, 400)"))
            await cdp("Page.navigate", url=CONSOLE + "/hosts")
            check("and the hosts page sends to the account to upgrade",
                  await soon(lambda: cdp.js("location.pathname + location.search === '/account?upgrade=1' && !!document.querySelector('[data-testid=locked]')")),
                  await page())
            check("which says what happened and that the hosts keep running",
                  await soon(has("your hosts keep running")), await cdp.js("document.body.innerText.slice(0, 600)"))
            check("with no trial bar, and the way to upgrade",
                  await cdp.js(f"!{bar} && document.querySelector('[data-membership]')?.dataset.membership === 'none'"))
            check("the menu shows the hosts locked",
                  await cdp.js("!!document.querySelector('nav[aria-label=Site] a[data-locked][href=\"/account?upgrade=1\"]')"))
            for path in ("/groups", "/workspaces"):
                await cdp("Page.navigate", url=CONSOLE + path)
                check(f"{path} sends to the account too",
                      await soon(lambda: cdp.js("location.pathname + location.search === '/account?upgrade=1' && document.readyState === 'complete'")),
                      await page())
            # Upgrading is at clusterlean.com, IAM's membership page (#172): it
            # says where the account stands and how to pay or ask, and goes back.
            check("the upgrade goes to the membership page at IAM",
                  await soon(lambda: cdp.js("!!document.querySelector('[data-testid=upgrade]')")), await page())
            await cdp.js("document.querySelector('[data-testid=upgrade]').click()")
            check("which says the account isn't a member, and how to become one",
                  await soon(lambda: cdp.js(f"location.origin === {IAM_URL!r} && !document.querySelector('#membership')?.hidden"
                                            " && /not a member yet/.test(document.querySelector('#membership').innerText)"
                                            " && (!document.querySelector('#pay').hidden"
                                            " || !document.querySelector('#membership [data-field=\"pay-soon\"]').hidden)")),
                  await cdp.js("location.href + ' ' + document.body.innerText.slice(0, 400)"))
            await cdp.js("document.querySelector('#membership [data-field=\"back\"]').click()")
            check("and back to the account on the console",
                  await soon(lambda: cdp.js(f"location.origin === {CONSOLE!r} && location.pathname === '/account'")),
                  await cdp.js("location.href"))
        beat = await host.calls_home()
        check("and the host still calls home and holds its relay socket", beat == "ok" and not running.done(), beat)

        running.cancel()
        await asyncio.gather(running, return_exceptions=True)
    sys.exit(1 if failures else 0)


asyncio.run(main())
