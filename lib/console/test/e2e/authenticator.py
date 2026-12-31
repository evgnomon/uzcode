# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
The journey's authenticator app (lib/iam, #300): it makes the codes a login
at IAM takes from the secret IAM showed when the app was set up. Only the
standard library, so it runs wherever journey.py does. The secret is never
printed: what a run says goes into an issue when it fails.
"""
import asyncio
import base64
import hashlib
import hmac
import struct
import time

STEP = 30


class App:
    def __init__(self, secret=""):
        self.secret = "".join(secret.split()).upper()
        # The half minute of the last code used: IAM takes each once.
        self.used = 0

    def __repr__(self):
        return "App(set up)" if self.secret else "App()"

    def at(self, step):
        """The code for the half minute numbered `step`."""
        key = base64.b32decode(self.secret + "=" * (-len(self.secret) % 8))
        digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
        at = digest[-1] & 15
        return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06}"

    async def code(self):
        """The code shown now, once it's one that wasn't used yet, and with a
        few seconds left to type it."""
        while time.time() // STEP <= self.used or time.time() % STEP > STEP - 4:
            await asyncio.sleep(0.5)
        self.used = int(time.time() // STEP)
        return self.at(self.used)


if __name__ == "__main__":
    # RFC 6238's vectors, cut to six digits.
    app = App(base64.b32encode(b"12345678901234567890").decode())
    for now, code in ((59, "287082"), (1111111109, "081804"), (2000000000, "279037")):
        assert app.at(now // STEP) == code, now
    print("ok")
