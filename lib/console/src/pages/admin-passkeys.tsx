// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Your passkeys for your clusters' admin tokens (#152, lib/passkeys.ts).

import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ErrorNote, Notice, problem } from "@/components/layout";
import { del, get, post } from "@/lib/api";
import { makePasskey, passkeysHere, type AdminPasskey } from "@/lib/passkeys";

const day = (seconds: number) =>
  new Date(seconds * 1000).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });

interface Listed {
  rp_id: string;
  admin: string;
  passkeys: AdminPasskey[];
}

/** For an account that opens admin shells (shell.admin). */
export function AdminPasskeys({ have, label }: { have: string[]; label: string }) {
  const may = have.includes("shell.admin");
  const [listed, setListed] = useState<Listed | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState<ReactNode>("");
  const [busy, setBusy] = useState(false);
  const [made, setMade] = useState(false);

  const load = useCallback(async () => {
    try {
      setListed(await get<Listed>("/account/admin-passkeys"));
    } catch (err) {
      setError(problem(err));
    }
  }, []);
  useEffect(() => {
    if (may) void load();
  }, [may, load]);
  if (!may) return null;

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!listed) return;
    setBusy(true);
    setError("");
    setMade(false);
    try {
      const ids = listed.passkeys.map((p) => p.id);
      const body = await makePasskey(listed.rp_id, listed.admin, label, name.trim(), ids);
      await post("/account/admin-passkeys", body);
      setName("");
      setMade(true);
      await load();
    } catch (err) {
      setError(err instanceof DOMException ? "No passkey was made." : problem(err));
    }
    setBusy(false);
  };
  const remove = (id: string) =>
    del(`/account/admin-passkeys/${encodeURIComponent(id)}`).then(load, (err: Error) => setError(problem(err)));

  return (
    <Card className="mb-8 gap-0 rounded-lg py-5 shadow-none" aria-label="Admin passkeys">
      <CardContent className="px-5">
        <h3 className="mb-3">Admin passkeys</h3>
        <p className="mb-3 text-muted-foreground">
          Your clusters' controllers give an admin shell's kubectl its token only after a touch of one of these. A new one
          counts once your cluster's config takes it in; until then it's kept here and nowhere else.
        </p>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
        {made ? <Notice>Made. Your cluster takes it in from here with its config.</Notice> : null}
        {listed?.passkeys.length ? (
          <ul className="mb-4" data-testid="admin-passkeys">
            {listed.passkeys.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 border-b py-2 last:border-b-0" data-testid="admin-passkey">
                <span>
                  <span className="font-medium">{p.name || "Unnamed passkey"}</span>{" "}
                  <span className="text-xs text-muted-foreground">made {day(p.created_at)}</span>
                </span>
                <Button size="sm" variant="ghost" onClick={() => void remove(p.id)}>
                  Remove
                </Button>
              </li>
            ))}
          </ul>
        ) : null}
        {passkeysHere() ? (
          <form onSubmit={add} className="grid gap-3" aria-label="New admin passkey">
            <div className="grid gap-1.5">
              <Label htmlFor="passkey-name">What it's on</Label>
              <Input id="passkey-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="laptop, phone" />
            </div>
            <Button type="submit" variant="outline" disabled={busy || !listed}>
              Make a passkey
            </Button>
          </form>
        ) : (
          <p className="text-muted-foreground">This browser can't make passkeys.</p>
        )}
      </CardContent>
    </Card>
  );
}
