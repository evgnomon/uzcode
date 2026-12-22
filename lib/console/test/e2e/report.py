# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Says how the journey went on a live site where it's seen: an issue on
git.clusterlean.com (scripts/e2e_site.sh runs it after each daily run).

    report.py fail LOG [SHOT]   opens the issue, or comments on the one
                                still open: what failed, the end of the
                                run's log, and its screenshot attached
    report.py pass LOG          closes the open one, saying it walks again

FORGEJO (https://git.clusterlean.com), FORGEJO_REPO (uzcode/uzcode) and
FORGEJO_TOKEN (one that may write issues) say where; SITE names the site
in the title. Only the standard library.
"""
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import uuid

FORGEJO = os.environ.get("FORGEJO", "https://git.clusterlean.com").rstrip("/")
REPO = os.environ.get("FORGEJO_REPO", "uzcode/uzcode")
TOKEN = os.environ["FORGEJO_TOKEN"]
SITE = os.environ.get("SITE", "https://uzcode.ai")
TITLE = f"e2e: the journey broke on {urllib.parse.urlparse(SITE).netloc or SITE}"
COMMIT = os.environ.get("COMMIT", "")


def call(method, path, body=None, raw=None, content_type="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    request = urllib.request.Request(f"{FORGEJO}/api/v1{path}", method=method, data=data, headers={
        "authorization": f"token {TOKEN}", "content-type": content_type, "accept": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as answer:
        text = answer.read()
        return json.loads(text) if text else None


def open_issue():
    """The open issue the last failure made, if one."""
    query = urllib.parse.urlencode({"state": "open", "type": "issues", "q": TITLE, "limit": 50})
    return next((i for i in call("GET", f"/repos/{REPO}/issues?{query}") or [] if i["title"] == TITLE), None)


def attach(path, file):
    """Attaches `file` to the issue or comment at `path`: its download URL."""
    boundary = uuid.uuid4().hex
    with open(file, "rb") as f:
        data = f.read()
    raw = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"{os.path.basename(file)}\"\r\n"
           "Content-Type: image/png\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    return call("POST", f"{path}/assets", raw=raw, content_type=f"multipart/form-data; boundary={boundary}")["browser_download_url"]


def told(log):
    """What failed and how the run ended, for the issue."""
    with open(log, errors="replace") as f:
        lines = f.read().splitlines()
    failed = [line[5:] for line in lines if line.startswith("FAIL ")]
    tail = "\n".join(lines[-80:]).replace("```", "'''")
    what = "\n".join(f"- {re.sub(r'[`]', '', f)[:300]}" for f in failed) or "- the run stopped before the journey's checks (its log ends below)"
    at = f" at `{COMMIT[:12]}`" if COMMIT else ""
    return f"The daily walk of `lib/console/test/e2e/journey.py` on {SITE}{at} failed:\n\n{what}\n\nThe run's log ends:\n\n```\n{tail}\n```\n"


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("pass", "fail"):
        sys.exit("usage: report.py fail LOG [SHOT] | report.py pass LOG")
    how, log = sys.argv[1], sys.argv[2]
    shot = sys.argv[3] if len(sys.argv) > 3 and os.path.isfile(sys.argv[3]) else None
    issue = open_issue()
    if how == "pass":
        if issue:
            at = f" at `{COMMIT[:12]}`" if COMMIT else ""
            call("POST", f"/repos/{REPO}/issues/{issue['number']}/comments", {"body": f"The journey walks again on {SITE}{at}."})
            call("PATCH", f"/repos/{REPO}/issues/{issue['number']}", {"state": "closed"})
            print(f"report: closed #{issue['number']}")
        return
    body = told(log)
    if issue:
        body = "Still broken.\n\n" + body
        comment = call("POST", f"/repos/{REPO}/issues/{issue['number']}/comments", {"body": body})
        where = f"/repos/{REPO}/issues/comments/{comment['id']}"
        number = issue["number"]
    else:
        body += "\nThe daily run closes this issue once the journey walks again.\n"
        made = call("POST", f"/repos/{REPO}/issues", {"title": TITLE, "body": body})
        where = f"/repos/{REPO}/issues/{made['number']}"
        number = made["number"]
    if shot:
        # The page as the run left it, in the text where it's seen.
        url = attach(where, shot)
        call("PATCH", where, {"body": f"{body}\nThe page as the run left it:\n\n![the page]({url})\n"})
    print(f"report: {FORGEJO}/{REPO}/issues/{number}")


main()
