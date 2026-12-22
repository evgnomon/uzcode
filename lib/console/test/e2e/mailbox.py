# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
The mailbox the journey's kept account gets its codes in, when it walks a
live site (scripts/e2e_site.sh): an account on our own mail server, read
over IMAP with TLS. Only the standard library, so it runs wherever
journey.py does.

The run empties it first, so the codes it finds are the ones this run
asked for, in the order they came. Each is looked for in the inbox and in
any junk folder, and said where it landed: a code in junk is one a user
wouldn't see.
"""
import email
import email.header
import imaplib
import re

# "123456 is your Clusterlean code" (lib/iam/src/server/accounts.rs).
CODE = re.compile(r"\b(\d{4,10}) is your .+ code\b")
LIST = re.compile(r'\((?P<flags>[^)]*)\) (?:"[^"]*"|NIL) (?P<name>.+)')


class Mailbox:
    def __init__(self, host, user, password, port=993):
        self.host, self.user, self.password, self.port = host, user, password, port

    def _open(self):
        box = imaplib.IMAP4_SSL(self.host, self.port, timeout=30)
        box.login(self.user, self.password)
        return box

    @staticmethod
    def _folders(box):
        """The inbox and the junk folders, as IMAP names them."""
        found = ["INBOX"]
        _, lines = box.list()
        for line in lines or []:
            m = LIST.match(line.decode(errors="replace") if isinstance(line, bytes) else str(line))
            if not m:
                continue
            name = m["name"].strip()
            if "\\Junk" in m["flags"] or re.search(r"junk|spam", name, re.I):
                found.append(name)
        return found

    @staticmethod
    def _quoted(name):
        return name if name.startswith('"') else '"' + name.replace('"', '\\"') + '"'

    def empty(self):
        """Deletes every mail in the inbox and the junk folders."""
        box = self._open()
        try:
            for folder in self._folders(box):
                typ, _ = box.select(self._quoted(folder))
                if typ != "OK":
                    continue
                _, ids = box.search(None, "ALL")
                if ids and ids[0]:
                    box.store("1:*", "+FLAGS", "\\Deleted")
                    box.expunge()
                box.close()
        finally:
            box.logout()

    def codes(self):
        """The codes mailed since it was emptied, oldest first: (code, folder)."""
        found = []
        box = self._open()
        try:
            for folder in self._folders(box):
                typ, _ = box.select(self._quoted(folder), readonly=True)
                if typ != "OK":
                    continue
                _, ids = box.search(None, "ALL")
                for n in (ids[0] or b"").split():
                    _, parts = box.fetch(n, "(INTERNALDATE BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
                    for part in parts:
                        if not isinstance(part, tuple):
                            continue
                        when = imaplib.Internaldate2tuple(part[0]) or ()
                        subject = str(email.header.make_header(email.header.decode_header(
                            email.message_from_bytes(part[1]).get("Subject", ""))))
                        m = CODE.search(subject)
                        if m:
                            found.append((tuple(when), int(n), m[1], folder))
                box.close()
        finally:
            box.logout()
        return [(code, folder) for _, _, code, folder in sorted(found)]
