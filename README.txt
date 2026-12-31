License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)

uzcode - Intelligence without overhead
==============================

Use code! When your coding agent can run code, it solves problems better and
burns fewer tokens doing it, so it has more time left for the interesting
stuff.

To run code, an agent needs a place to run it; it can't work in a void.
uzcode is that container: machines your agent can spin up, tools it can
run, and an API it can call.

uzcode is an open source platform under HGL. It creates an environment to
work in and keeps it running, for any company, and it's developed by
Clusterlean and other contributors. The code is right here.

The easiest way to use it is uzcode.ai. It's already set up and kept
running, so your agents can start working today:

  1. Sign in at https://uzcode.ai and get an API key.
  2. Hand it to your agent. For Claude Code that's one line:

       claude mcp add uzcode -e UZCODE_MCP_API_KEY=<your key> -- uz-agent-mcp

Cursor, Codex, Gemini CLI, opencode and friends, see:
https://git.clusterlean.com/uzcode/uzcode/src/branch/master/docs/coding-agents.md

Upgrades, backups and uptime are on us, not your weekend. What that costs,
and what comes with it, is at https://clusterlean.com/uzcode/


Running it yourself
-------------------

The code is here under the HGL General License (COPYING). On a Debian or
Ubuntu box, put the `uz` and `uz-sync` binaries on your PATH, then:

  uz sync -t uzcode -d

It clones this repository, installs what the build needs, then builds and
installs the rest of the tools. Then run `uz help`.

Everything uzcode.ai hosts, like monitoring, the audit log and backups,
you can run yourself too; it just takes machines and someone watching them.
If you'd rather someone else makes sure it doesn't break, Clusterlean is
happy to help: https://clusterlean.com/uzcode/


Contributing
------------

Patches are welcome. See CONTRIBUTING.md (commits need a Signed-off-by line)
and CODE_OF_CONDUCT.md.


No Warranty
-----------

The following disclaimers must keep being prominently displayed in the
documentation and any other materials for the Covered Work or a Derivative
Work:

EXCEPT WHEN OTHERWISE STATED IN WRITING, THE COPYRIGHT HOLDERS AND/OR OTHER
PARTIES PROVIDE THE COVERED WORK "AS IS" WITHOUT IMPLIED WARRANTIES OF FITNESS
FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, MERCHANTABILITY AND TITLE, AND ANY
OTHER KIND OF EXPRESSED OR IMPLIED WARRANTIES.

IN NO EVENT SHALL ANY COPYRIGHT HOLDER, OR ANY OTHER PARTY WHO MAY MODIFY
AND/OR REDISTRIBUTE THE PROGRAM AS PERMITTED ABOVE BE LIABLE FOR ANY DIRECT,
INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
LOSS OF GOODWILL, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THE
COVERED WORK OR AS A RESULT OF OUR LICENSE, EVEN IF ADVISED OF THE POSSIBILITY
OF SUCH DAMAGE.

Nevertheless, you retain the option to extend offers of support, warranties,
indemnities, or other liability obligations and/or rights in alignment with
this License. Such offers may be provided in exchange for a fee, at your
discretion. This provision allows you to engage in commercial transactions by
offering additional services or assurances while remaining compliant with the
terms of this License.
