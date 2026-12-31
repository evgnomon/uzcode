# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through the work packages board (#223),
against mock_api.py and the console served on :8080 (scripts/e2e.sh runs
all three): the columns in priority order, a reorder, approving a
proposal in a dialog with the whole body and its sha256, which a
double-click doesn't get through and one with no text doesn't get, answering
a parked decision with one of its options, one asked ahead back to be
approved again, reopening and accepting a review with its links
into the forge, accepting another, proposing a package, and none of the buttons for an
account that may only read. Then (#259) each move again by dragging a card
to another column, a refused one, one from the "Move to" menu by keyboard,
what a body names as links,
and a comment that reopens a review. The board by result is
work_projects.py's.
"""
import asyncio
import hashlib
import json
import sys

from browser import browser, check, failures, log, logged, until

# The columns, which most of this drives; /work alone has them by result.
COLUMNS = "/work?view=state"
URL = f"http://localhost:8080{COLUMNS}"
BODY = "Line one.\nLine two, with ünïcode."


async def main():
    async with browser(URL, 9336) as (cdp, http):
        has = lambda s: (lambda: cdp.js(f"document.body.innerText.includes({json.dumps(s)})"))
        exists = lambda sel: (lambda: cdp.js(f"!!document.querySelector({json.dumps(sel)})"))
        click = lambda sel: cdp.js(f"(() => {{ const b = document.querySelector({json.dumps(sel)}); b?.click(); return !!b; }})()")
        button = lambda text, within="document": cdp.js(
            f"(() => {{ const b = [...({within}).querySelectorAll('button')].find(b => b.innerText.trim() === {json.dumps(text)}); b?.click(); return !!b; }})()"
        )
        column = lambda state: cdp.js(f"[...document.querySelectorAll('[data-column={state}] [data-package]')].map(li => li.dataset.package)")

        # An option's button is named by its words, which lie over it.
        option = lambda text: cdp.js(
            "(() => { const b = [...document.querySelectorAll('[aria-label=Options] button')]"
            f".find(b => document.getElementById(b.getAttribute('aria-labelledby'))?.innerText === {json.dumps(text)}); b?.click(); return !!b; }})()"
        )
        fill = lambda sel, text: cdp.js(
            f"(() => {{ const t = document.querySelector({json.dumps(sel)}); if (!t) return false;"
            " const proto = t.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;"
            f" Object.getOwnPropertyDescriptor(proto, 'value').set.call(t, {json.dumps(text)});"
            " t.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )

        async def post_by_key(box):
            await cdp.js(f"document.querySelector({json.dumps(box)}).focus()")
            await cdp.key("Enter", "Enter", mods=2)

        async def goto(path):
            await cdp("Page.navigate", url=f"http://localhost:8080{path}")
            await asyncio.sleep(0.3)

        async def at_mock(route, body=None):
            async with http.post(f"http://localhost:8000/{route}", json=body) as r:
                check(f"the mock takes {route}", r.status == 204)

        # The board: a column per state, the backlog first to go first.
        check("the board has its columns", await until(lambda: cdp.js("document.querySelectorAll('[data-column]').length"), 7) == 7)
        check("the backlog goes by priority", await until(lambda: column("backlog"), ["WP-2", "WP-3"]) == ["WP-2", "WP-3"], str(await column("backlog")))
        dots = lambda: cdp.js("Object.fromEntries([...document.querySelectorAll('[data-column] h2 [data-dot]')].map(d => [d.dataset.dot, getComputedStyle(d).backgroundColor]))")
        colours = await dots()
        check("each column has a colour of its own", len(colours) == 7 and len(set(colours.values())) == 7, str(colours))
        check("a drafted proposal is marked so", await until(exists("[data-column=proposal] [data-package=WP-1] [data-testid=drafted-mark]"), True))
        check("the menu has the board", await cdp.js("!!document.querySelector('nav[aria-label=Site] a[href=\"/work\"]')"))

        # The same colours by result, and on a package's page.
        pills = lambda: cdp.js("[...document.querySelectorAll('[data-pill]')].map(p => [p.dataset.pill, getComputedStyle(p).color])")
        for path in ("/work", "/work?wp=WP-4"):
            await goto(path)
            await until(exists("[data-pill=parked]"), True)
            got = await pills()
            check(f"{path} has the columns' colours", bool(got) and all(colours[state] == colour for state, colour in got), str(got))
        await goto(COLUMNS)
        await until(lambda: column("backlog"), ["WP-2", "WP-3"])

        # Reorder: up past one with a higher priority takes one more.
        check("a package moves up", await click('[aria-label="Move WP-3 up"]'))
        check("as a new priority", await logged(http, "plan WP-3 6"), str(await log(http)))
        check("and the column reads so", await until(lambda: column("backlog"), ["WP-3", "WP-2"]) == ["WP-3", "WP-2"])

        # Approving: the body as shown, its sha256 pinned.
        await goto("/work?wp=WP-1")
        check("a proposal shows its body", await until(lambda: cdp.js("document.querySelector('[data-testid=body]')?.innerText"), BODY) == BODY)
        check("says it isn't approved", await until(has("Not approved yet"), True))
        check("says a model drafted it", await until(has("Drafted by a-model (openrouter) from its issues"), True))
        sha = hashlib.sha256(BODY.encode()).hexdigest()
        opener = "[...document.querySelectorAll('[data-testid=approval] button')].find(b => b.innerText.trim() === 'Approve…')"
        await until(lambda: cdp.js(f"!!{opener}"), True)
        x, y = await cdp.js(f"(() => {{ const b = {opener}; b.scrollIntoView({{ block: 'center' }}); const r = b.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }})()")
        for count in (1, 2):
            await cdp.mouse("mousePressed", x, y, clickCount=count)
            await cdp.mouse("mouseReleased", x, y, clickCount=count)
        yes = "[...document.querySelectorAll('dialog[open] button')].find(b => b.innerText.trim() === 'Approve WP-1 as it reads')"
        check("a double-click on Approve only opens the dialog", await until(lambda: cdp.js(f"{yes}?.disabled === false"), True))
        shown = await cdp.js("document.querySelector('dialog').innerText")
        check("with the whole text and its sha256", BODY in shown and sha in shown, shown)
        # As if the dialog's button had come up right under the pointer.
        await cdp.js(f"{yes}.dispatchEvent(new MouseEvent('click', {{ bubbles: true, cancelable: true, detail: 2 }}))")
        await asyncio.sleep(0.5)
        check("the second click of a double one approves nothing", not any(line.startswith("approve") for line in await log(http)), str(await log(http)))
        check("Cancel leaves it a proposal", await button("Cancel", "document.querySelector('dialog')") and await until(exists("dialog"), False) is False
              and await exists("[data-package=WP-1][data-state=proposal]")())
        await cdp.js(f"{opener}.click()")
        await until(lambda: cdp.js(f"{yes}?.disabled === false"), True)
        check("a click of its own approves it", await button("Approve WP-1 as it reads", "document.querySelector('dialog')"))
        check("with the sha256 of the body shown", await logged(http, f"approve WP-1 {sha}"), str(await log(http)))
        check("it's in the backlog", await until(exists("[data-package=WP-1][data-state=backlog]"), True))
        check("approved by you", await until(has("Approved by t"), True))
        check("the log says so, and where", await until(has("t approved it on the console"), True))

        # A parked decision: the question and its options.
        await goto("/work?wp=WP-4")
        check("drive's question shows", await until(lambda: cdp.js("document.querySelector('[data-testid=question]')?.innerText"), "Which way?") == "Which way?")
        check("with its options", await option("Right"))
        check("an option is the answer", await logged(http, "answer WP-4 Right"))
        check("back to the backlog", await until(exists("[data-package=WP-4][data-state=backlog]"), True))

        # A review: its summary and links, reopened with notes, then accepted.
        await goto("/work?wp=WP-5")
        check("the summary shows", await until(has("Did it all."), True))
        href = lambda kind: cdp.js(f"document.querySelector('[data-link={kind}] a')?.href ?? null")
        check("the commit opens in the forge", await href("commit") == "https://git.clusterlean.com/uzcode/uzcode/commit/17e48a25aabbccdd", await href("commit"))
        check("the issue opens in the forge", await href("forgejo_issue") == "https://git.clusterlean.com/uzcode/uzcode/issues/223")
        check("the session is named", await until(lambda: cdp.js("document.querySelector('[data-link=session]')?.innerText.includes('s-123')"), True))
        check("Reopen asks for notes", await button("Reopen…"))
        await cdp.js(
            "(() => { const t = document.querySelector('textarea[aria-label=\"What\\'s left\"]');"
            " Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(t, 'Tests too');"
            " t.dispatchEvent(new Event('input', { bubbles: true })); })()"
        )
        check("reopens with them", await button("Reopen WP-5"))
        check("the notes go along", await logged(http, "reopen WP-5 Tests too"), str(await log(http)))
        check("it's in the backlog again", await until(exists("[data-package=WP-5][data-state=backlog]"), True))

        # A comment moves nothing, and the box empties once it's in.
        check("a package takes a comment", await fill("form[aria-label=Comment] textarea", "Mind WP-2 too"))
        await button("Comment", "document.querySelector('form[aria-label=Comment]')")
        check("it goes to the API", await logged(http, "comment WP-5 Mind WP-2 too"))
        check("it's in the log, with its links", await until(exists("[data-kind=comment] a[href='/work?wp=WP-2']"), True))
        check("the box is empty again", await until(lambda: cdp.js("document.querySelector('form[aria-label=Comment] textarea')?.value"), "") == "")
        check("the package stays where it was", await exists("[data-package=WP-5][data-state=backlog]")())

        # Ctrl+Enter posts it too; Enter alone is a new line.
        comment = "form[aria-label=Comment] textarea"
        await cdp.js(f"document.querySelector({json.dumps(comment)}).focus()")
        await cdp.type("By keyboard")
        await cdp.key("Enter", "Enter", text="\r")
        await cdp.type("on two lines")
        check("Enter is a new line", await until(lambda: cdp.js(f"document.querySelector({json.dumps(comment)}).value"), "By keyboard\non two lines") == "By keyboard\non two lines")
        await cdp.key("Enter", "Enter", mods=2)
        check("Ctrl+Enter posts the comment", await logged(http, "comment WP-5 By keyboard\non two lines"), str(await log(http)))
        check("and empties the box", await until(lambda: cdp.js(f"document.querySelector({json.dumps(comment)})?.value"), "") == "")

        await goto("/work?wp=WP-7")
        check("another review offers Accept", await until(lambda: button("Accept", "document.querySelector('[aria-label=Review]') ?? document"), True))
        check("accepting goes to the API", await logged(http, "accept WP-7"))
        check("and it's done", await until(exists("[data-package=WP-7][data-state=done]"), True))
        check("the log says who accepted it", await until(has("t accepted it"), True))

        # A package's budget, and the limit for a day.
        await goto("/work?wp=WP-3")
        used = lambda: cdp.js("document.querySelector('[data-testid=used]')?.innerText")
        said = "1h 12m and 23.4M tokens used, 48m 00s left of 2h 00m"
        check("a package says what it used of its budget", await until(used, said) == said, str(await used()))
        await fill("form[aria-label=Budget] input[aria-label='Working time']", "")
        check("a budget needs an amount", await until(has("one of them at least"), True))
        await fill("form[aria-label=Budget] input[aria-label='Working time']", "1h30m")
        await fill("form[aria-label=Budget] input[aria-label=Tokens]", "5M")
        await button("Set", "document.querySelector('form[aria-label=Budget]')")
        check("another budget goes to the API", await logged(http, "budget WP-3 5400000 5000000"), str(await log(http)))
        await goto(COLUMNS)
        today = lambda: cdp.js("document.querySelector('[data-testid=today]')?.innerText")
        check("the board says what today used", await until(has("Today: 3h 05m and 60.2M tokens, with no limit."), True), str(await today()))
        check("a day's limit has a form", await button("Daily limit…"))
        await fill("form[aria-label='Daily limit'] input[aria-label='Working time']", "3h")
        await button("Set", "document.querySelector('form[aria-label=\"Daily limit\"]')")
        check("the limit goes to the API", await logged(http, "limit 10800000 None True"), str(await log(http)))
        check("past it, the board says new packages wait", await until(has("limit of 3h 00m is reached: new packages wait until"), True), str(await today()))

        # Proposing: a form, then the new package's page.
        await goto(COLUMNS)
        check("Propose opens a form", await until(lambda: button("Propose a package"), True))
        form = 'form[aria-label="Propose a package"]'
        await until(exists(form), True)
        check("with only the prompt to fill in", await exists(f"{form} textarea")() and not await exists(f"{form} input")())
        check("the title and repository show when asked for", await button("Title and repository (optional)"))
        await until(exists(f"{form} input[list]"), True)
        await cdp.js(
            f"(() => {{ const f = document.querySelector({json.dumps(form)}); const set = (el, v) => {{"
            " const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;"
            " Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); };"
            " const [title, repo] = f.querySelectorAll('input'); set(title, 'A new one'); set(repo, 'uzcode/uzcode');"
            " set(f.querySelector('textarea'), 'Make it so.'); })()"
        )
        check("and proposes it", await button("Propose it", f"document.querySelector({json.dumps(form)})"))
        check("under your name", await logged(http, "propose A new one uzcode/uzcode"), str(await log(http)))
        check("on to its page", await until(exists("[data-package=WP-8][data-state=proposal]"), True))

        # The prompt alone will do.
        await goto(COLUMNS)
        await until(lambda: button("Propose a package"), True)
        await until(exists(form), True)
        await cdp.js(
            f"(() => {{ const el = document.querySelector({json.dumps(form)}).querySelector('textarea');"
            " Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(el, 'Just this.');"
            " el.dispatchEvent(new Event('input', { bubbles: true })); })()"
        )
        await post_by_key(f"{form} textarea")
        check("Ctrl+Enter proposes a prompt alone, without a title or a repository", await logged(http, "propose None None"), str(await log(http)))
        check("its first line is its title", await until(lambda: cdp.js("document.querySelector('[data-package=WP-9] h1')?.innerText.includes('Just this.')"), True))
        check("and it links to no repository", not await cdp.js("!!document.querySelector('[data-package=WP-9] header a')"))

        # Who may only read sees no buttons.
        async with http.post("http://localhost:8000/_permissions", json=["work.read"]) as r:
            check("the account may only read now", r.status == 204)
        await goto("/work?wp=WP-8")
        check("the package still shows", await until(exists("[data-package=WP-8]"), True))
        buttons = lambda: cdp.js("[...document.querySelectorAll('article button')].map(b => b.innerText.trim()).filter(Boolean)")
        check("but no Approve, Drop or priority", await buttons() == [], str(await buttons()))
        await goto(COLUMNS)
        await until(lambda: column("backlog"), ["WP-3", "WP-2", "WP-1", "WP-4", "WP-5"])
        check("no dragging", not await cdp.js("!!document.querySelector('[data-package][draggable=true]')"))
        check("no reordering and no moving", not await cdp.js("!!document.querySelector('[aria-label^=\"Move \"]')"))
        check("no proposing", not await cdp.js("[...document.querySelectorAll('button')].some(b => b.innerText.includes('Propose'))"))
        async with http.post("http://localhost:8000/_permissions", json=[]):
            pass
        await goto("/")
        await until(exists('nav[aria-label=Site] a[href="/account"]'), True)
        check("without work.read the menu has no board", not await cdp.js("!!document.querySelector('nav[aria-label=Site] a[href=\"/work\"]')"))

        # Dragging (#259), on the board as it was at the start, wide enough
        # to have every column in view.
        await cdp("Emulation.setDeviceMetricsOverride", width=1900, height=1000, deviceScaleFactor=1, mobile=False)
        await at_mock("_permissions", ["work.read", "work.propose", "work.approve", "work.plan", "work.answer", "work.accept"])
        await at_mock("_board")
        await goto(COLUMNS)
        await until(lambda: column("backlog"), ["WP-2", "WP-3"])

        async def middle(sel, down=0.5):
            box = await cdp.js(f"(() => {{ const r = document.querySelector({json.dumps(sel)})?.getBoundingClientRect(); return r && [r.x, r.y, r.width, r.height]; }})()")
            return box[0] + box[2] / 2, box[1] + box[3] * down

        card = lambda key: f"[data-column] [data-package={key}]"
        takes = lambda: cdp.js("Object.fromEntries([...document.querySelectorAll('[data-takes]')].map(c => [c.dataset.column, c.dataset.takes]))")
        dialog = lambda act: exists(f"dialog[open][data-move={act}]")
        no_dialog = lambda: cdp.js("!document.querySelector('dialog')")
        said = lambda sel: (lambda: cdp.js(f"document.querySelector({json.dumps(sel)})?.innerText ?? null"))

        async def drag(key, sel, down=0.5, lights=None):
            """Drags `key`'s card, by its title, onto `sel`."""
            # No card can be picked up while a move is still on its way.
            await until(lambda: cdp.js(f"document.querySelector({json.dumps(card(key))})?.draggable ?? false"), True)
            data = await cdp.pick_up(*await middle(f"{card(key)} a"))
            if lights is not None:
                got = await until(takes, lights)
                check(f"{key} in hand lights up only where it may go", got == lights, str(got))
            x, y = await middle(sel, down)
            await cdp.carry(data, x, y)
            await cdp.let_go(data, x, y)
            check(f"{key} is let go", await until(takes, {}) == {})

        await drag("WP-3", card("WP-2"), 0.1, {"backlog": "order", "dropped": "drop"})
        check("a card dragged above another goes before it", await logged(http, "plan WP-3 6"), str(await log(http)))
        check("and stays there", await until(lambda: column("backlog"), ["WP-3", "WP-2"]) == ["WP-3", "WP-2"])

        await drag("WP-1", "[data-column=review]", lights={"backlog": "approve", "dropped": "drop"})
        await asyncio.sleep(0.3)
        check("review takes no drop", await column("proposal") == ["WP-1"] and await no_dialog())

        await drag("WP-1", "[data-column=backlog]")
        check("proposal to backlog asks to approve", await until(dialog("approve"), True))
        check("showing the body", await until(said("dialog [data-testid=body]"), BODY) == BODY)
        check("and its sha256", await until(said("dialog [data-testid=sha]"), sha) == sha)
        check("nothing is approved yet", not any(line.startswith("approve") for line in await log(http)))
        check("Cancel leaves it", await button("Cancel", "document.querySelector('dialog')"))
        check("where it was", await until(lambda: column("proposal"), ["WP-1"]) == ["WP-1"] and await no_dialog())
        await drag("WP-1", "[data-column=backlog]")
        await until(said("dialog [data-testid=sha]"), sha)
        check("approving it", await button("Approve WP-1 as it reads", "document.querySelector('dialog')"))
        check("approves that body", await logged(http, f"approve WP-1 {sha}"), str(await log(http)))
        check("into the backlog", await until(lambda: column("backlog"), ["WP-3", "WP-2", "WP-1"]) == ["WP-3", "WP-2", "WP-1"] and await until(no_dialog, True))

        await drag("WP-4", "[data-column=backlog]", lights={"backlog": "answer", "dropped": "drop"})
        check("parked to backlog asks the question", await until(said("dialog [data-testid=question]"), "Which way?") == "Which way?")
        check("with its options", await exists("dialog [aria-label=Options] button")())
        await fill("dialog textarea", "Neither")
        await post_by_key("dialog textarea")
        check("Ctrl+Enter answers in your own words", await logged(http, "answer WP-4 Neither"), str(await log(http)))
        check("and it's in the backlog", await until(lambda: cdp.js("!!document.querySelector('[data-column=backlog] [data-package=WP-4]')"), True))

        await drag("WP-5", "[data-column=backlog]", lights={"backlog": "reopen", "done": "accept", "dropped": "drop"})
        check("review to backlog asks for notes", await until(dialog("reopen"), True))
        await at_mock("_refuse", "WP-5 can't be reopened now.")
        await fill("dialog textarea", "Docs too")
        await button("Reopen WP-5", "document.querySelector('dialog')")
        check("a refusal shows in the dialog", await until(lambda: cdp.js("document.querySelector('dialog [role=alert]')?.innerText.trim()"), "WP-5 can't be reopened now.") == "WP-5 can't be reopened now.")
        check("the card is back", await until(lambda: column("review"), ["WP-5", "WP-7"]) == ["WP-5", "WP-7"])
        check("the notes are kept", await cdp.js("document.querySelector('dialog textarea').value") == "Docs too")
        await post_by_key("dialog textarea")
        check("asked again with Ctrl+Enter, it reopens with them", await logged(http, "reopen WP-5 Docs too"), str(await log(http)))
        check("in the backlog", await until(lambda: cdp.js("!!document.querySelector('[data-column=backlog] [data-package=WP-5]')"), True))

        await at_mock("_refuse", "Someone was there first.")
        await drag("WP-7", "[data-column=done]")
        why = "WP-7 stays in review: Someone was there first."
        check("a refused accept says why", await until(said("[data-testid=refusal]"), why) == why)
        check("and puts the card back", await until(lambda: column("review"), ["WP-7"]) == ["WP-7"])
        await asyncio.sleep(0.5)
        check("the reason stays after the next look", await said("[data-testid=refusal]")() == why)
        await drag("WP-7", "[data-column=done]")
        check("review to done accepts", await logged(http, "accept WP-7"), str(await log(http)))
        check("it's done", await until(lambda: column("done"), ["WP-6", "WP-7"]) == ["WP-6", "WP-7"])
        check("and the reason is gone", await until(said("[data-testid=refusal]"), None) is None)
        check("done goes nowhere", await cdp.js("document.querySelector('[data-package=WP-6]').draggable") is False)

        await drag("WP-2", "[data-column=dropped]")
        check("a drop asks why", await until(dialog("drop"), True))
        await fill("dialog input", "Not needed")
        await button("Drop WP-2", "document.querySelector('dialog')")
        check("the reason goes along", await logged(http, "drop WP-2 Not needed"), str(await log(http)))
        check("it's dropped", await until(lambda: column("dropped"), ["WP-2"]) == ["WP-2"])

        # The same from the menu, with only the keyboard.
        await cdp.js("document.querySelector('[data-package=WP-3] [data-move-to]').focus()")
        await cdp.key("Enter", "Enter", text="\r")
        check("Move to opens a menu", await until(said("[role=menu]"), "Dropped\ndrop it…") == "Dropped\ndrop it…", str(await said("[role=menu]")()))
        await cdp.key("Enter", "Enter", text="\r")
        check("an item asks as dragging does", await until(dialog("drop"), True))
        await cdp.key("Escape", "Escape")
        check("Escape leaves it", await until(no_dialog, True) and await until(lambda: cdp.js("document.activeElement?.hasAttribute('data-move-to') ?? false"), True))
        await cdp.key("Enter", "Enter", text="\r")
        await until(exists("[role=menu]"), True)
        await cdp.key("Enter", "Enter", text="\r")
        await until(dialog("drop"), True)
        await cdp.type("By keyboard")
        await cdp.key("Enter", "Enter", text="\r")
        check("and it's made", await logged(http, "drop WP-3 By keyboard"), str(await log(http)))

        # What a body names is a link; the HTML in it is text.
        await goto("/work?wp=WP-6")
        named = lambda: cdp.js("[...document.querySelectorAll('[data-testid=body] a')].map(a => [a.innerText, a.href, a.target])")
        forge = "https://git.clusterlean.com/uzcode/uzcode"
        want = [
            ["WP-2", "http://localhost:8080/work?wp=WP-2", ""],
            ["uzcode/uzcode#259", f"{forge}/issues/259", "_blank"],
            ["#12", f"{forge}/issues/12", "_blank"],
            ["uzcode/uzcode@17e48a25aabb", f"{forge}/commit/17e48a25aabb", "_blank"],
            ["https://uzcode.ai/docs", "https://uzcode.ai/docs", "_blank"],
        ]
        check("what a body names are links", await until(named, want) == want, str(await named()))
        check("HTML in it is text", "<img src=x" in await said("[data-testid=body]")() and not await cdp.js("!!document.querySelector('[data-testid=body] img') || 'pwned' in window"))
        x, y = await middle("[data-testid=body] a")
        await cdp.js("window.same = true")
        await cdp.mouse("mousePressed", x, y)
        await cdp.mouse("mouseReleased", x, y)
        check("a package's link goes to its page", await until(exists("article[data-package=WP-2]"), True) and await cdp.js("location.search === '?wp=WP-2'"))
        check("without leaving the page", await cdp.js("window.same === true"))

        # On a review a comment is what's left: it reopens the package.
        await at_mock("_board")
        await goto("/work?wp=WP-5")

        # What its sessions took, their subagents' with them.
        tile = lambda name: cdp.js(f"document.querySelector('[data-tile=\"{name}\"]')?.innerText.replace(/\\s*\\n\\s*/g, '|')")
        for name, want in {
            "Tokens": "Tokens|1.3M|88% from the cache",
            "Largest context": "Largest context|130k|13% of 1.0M",
            "Subagents": "Subagents|1",
            "Jobs": "Jobs|1|1 at once at most",
            "Requests": "Requests|26|36 tool calls",
        }.items():
            check(f"what it took: {name}", await until(lambda: tile(name), want) == want, str(await tile(name)))
        cells = lambda s: cdp.js(f"[...document.querySelectorAll('[data-session=\"{s}\"] td')].map(td => td.innerText.trim()).join(' ')")
        want = "s-123 dev-1 claude-opus-5.6 5m 12s 23 32 1.3M 88% 15k 130k 1 1"
        check("a row for each session", await cells("s-123") == want, str(await cells("s-123")))
        want = "s-122 – claude-sonnet-5.5 1m 00s 3 4 – – – – 0 –"
        check("one from before uz counted says so", await cells("s-122") == want, str(await cells("s-122")))
        check("the subagents by kind", await has("1 explore on claude-haiku-5.5: 9 requests, 300k in, 3.0k out, largest context 41k")())

        check("a review says a comment reopens it", await until(has("It reopens the package"), True))
        await fill(comment, "The docs too")
        check("commenting on it", await button("Comment", "document.querySelector('form[aria-label=Comment]')"))
        check("goes to the API", await logged(http, "comment WP-5 The docs too"), str(await log(http)))
        check("and it's in the backlog", await until(exists("[data-package=WP-5][data-state=backlog]"), True))
        check("the log says it was reopened", await until(has("t reopened it"), True))

        # Several uz at work: each card says which one is on it.
        await at_mock("_board")
        await at_mock("_take", {"WP-2": "platinum", "WP-3": "dev-1"})
        await goto(COLUMNS)
        workers = lambda: cdp.js(
            "Object.fromEntries([...document.querySelectorAll('[data-column] [data-testid=worker]')].map(w => [w.closest('[data-package]').dataset.package, w.innerText]))"
        )
        want = {"WP-2": "on it: platinum", "WP-3": "on it: dev-1"}
        check("the board says which uz is on what", await until(workers, want) == want, str(await workers()))
        await goto("/work?wp=WP-3")
        check("so does its page", await until(said("header [data-testid=worker]"), "on it: dev-1") == "on it: dev-1")
        check("and its log", await until(has("uz-drive on dev-1 started it"), True))

        # When each was last heard of, and which has gone silent.
        await at_mock("_hear", {"WP-2": 12, "WP-3": 2})
        await goto(COLUMNS)
        want = {"WP-2": "on it: platinum · gone silent, last heard of 12 min ago", "WP-3": "on it: dev-1 · heard of 2 min ago"}
        check("the board says which uz went silent", await until(workers, want) == want, str(await workers()))
        await goto("/work?wp=WP-2")
        check("so does its page", await until(said("header [data-testid=worker]"), want["WP-2"]) == want["WP-2"])

        # A package that needs what no running uz has says so, until a
        # person changes what it needs.
        await at_mock("_board")
        await at_mock("_need", {"WP-3": ["secret:cloudflare"]})
        await goto(COLUMNS)
        waits = "needs secret:cloudflare · no running uz has secret:cloudflare"
        check("a card says what no uz has", await until(said("[data-package=WP-3] [data-testid=needs]"), waits) == waits)
        await goto("/work?wp=WP-3")
        check("so does the package's page", await until(said("header [data-testid=needs]"), waits) == waits)
        needs = "form[aria-label=Needs]"
        await fill(f"{needs} input", "silvermoon")
        check("a machine's name is no need", await until(has("Each is kind:name"), True))
        await fill(f"{needs} input", "tool:podman, kube:core")
        check("its needs change", await until(lambda: button("Set", f"document.querySelector('{needs}')"), True))
        check("in the API", await logged(http, "needs WP-3 kube:core tool:podman"), str(await log(http)))
        want = "needs kube:core, tool:podman"
        check("and the page has them", await until(said("header [data-testid=needs]"), want) == want)

        # Asked before its turn: the answer goes in the prompt, and the
        # package back to be approved with it.
        await at_mock("_board")
        await at_mock("_fields", {"WP-4": {"asked_ahead": True, "body": "Go."}})
        await goto("/work?wp=WP-4")
        check("answering what was asked ahead says it takes a new approval", await until(has("back to be approved with it"), True))
        check("one option answers it", await until(lambda: option("Right"), True) and await logged(http, "answer WP-4 Right"))
        check("back to a proposal", await until(exists("[data-package=WP-4][data-state=proposal]"), True))
        asked = "Go.\n\nDrive asked: Which way?\n\nThe answer: Right"
        check("the answer in its prompt", await until(lambda: cdp.js("document.querySelector('[data-testid=body]')?.innerText"), asked) == asked)
        check("not approved any more", await until(has("Not approved yet"), True))
        await button("Approve…")
        await until(exists("dialog[open] [data-testid=sha]"), True)
        await until(lambda: button("Approve WP-4 as it reads", "document.querySelector('dialog')"), True)
        check("approving it pins the answer too", await logged(http, f"approve WP-4 {hashlib.sha256(asked.encode()).hexdigest()}"), str(await log(http)))

        # With no text there's nothing to approve, and the page says so.
        await at_mock("_fields", {"WP-1": {"body": " \n"}})
        await goto("/work?wp=WP-1")
        empty = "WP-1 has no text, so it can't be approved"
        check("a package with no text says it can't be approved", await until(has(empty), True))
        check("and has no button for it", not await button("Approve…"))

        # Asked ahead, it's answered back to the proposals; one with no text
        # isn't approved by dragging either.
        await at_mock("_board")
        await at_mock("_fields", {"WP-4": {"asked_ahead": True}, "WP-1": {"body": ""}})
        await goto(COLUMNS)
        await until(lambda: column("backlog"), ["WP-2", "WP-3"])
        await drag("WP-4", "[data-column=proposal]", lights={"proposal": "answer", "dropped": "drop"})
        await until(dialog("answer"), True)
        await until(exists("dialog textarea"), True)
        await fill("dialog textarea", "Neither")
        await post_by_key("dialog textarea")
        check("what was asked ahead is answered into the proposals", await until(lambda: column("proposal"), ["WP-1", "WP-4"]) == ["WP-1", "WP-4"], str(await column("proposal")))
        await drag("WP-1", "[data-column=backlog]")
        refused = lambda: cdp.js(f"document.querySelector('dialog [data-testid=unapprovable]')?.innerText.startsWith({json.dumps(empty)}) ?? false")
        check("the dialog says why one with no text can't be approved", await until(refused, True))
        check("and has no button for it", not await cdp.js("[...document.querySelectorAll('dialog button')].some(b => b.innerText.includes('Approve'))"))

        # A package held until a set time says until when and for what, until
        # a person lets it go.
        await at_mock("_board")
        await at_mock("_hold", {"WP-3": ["2127-01-31T14:30:00Z", "the old bastion off for a day"]})
        held = lambda of: cdp.js(f"(document.querySelector('{of} [data-testid=held]')?.innerText ?? '').replace(/until .*2127.*, for/, 'until then, for')")
        want = "waits until then, for: the old bastion off for a day"
        for page, of in ((COLUMNS, "[data-package=WP-3]"), ("/work", "[data-package=WP-3]"), ("/work?wp=WP-3", "header")):
            await goto(page)
            check(f"{page} says until when it waits, and for what", await until(lambda: held(of), want) == want, str(await held(of)))
        check("a person lets it go", await until(lambda: button("Stop waiting"), True))
        check("in the API too", await logged(http, "hold WP-3  "), str(await log(http)))
        check("and it waits no more", await until(exists("header [data-testid=held]"), False) is False)
        wait = "form[aria-label=Wait]"
        await fill(f"{wait} input[type=datetime-local]", "2127-02-01T10:00")
        await fill(f"{wait} input:not([type=datetime-local])", "the new one up for a week")
        check("or has it wait", await until(lambda: button("Set", f"document.querySelector('{wait}')"), True))
        want = "waits until then, for: the new one up for a week"
        check("and the page says so", await until(lambda: held("header"), want) == want, str(await held("header")))
    sys.exit(1 if failures else 0)


asyncio.run(main())
