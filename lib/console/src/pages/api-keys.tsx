// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The account's API keys and the form for a new one (lib/api-keys.ts).

import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ErrorNote, Notice, problem } from "@/components/layout";
import { del, get, post } from "@/lib/api";
import { presetPermissions, type ApiKey, type Preset } from "@/lib/api-keys";

const EXPIRY: { label: string; days: number | null }[] = [
  { label: "Never", days: null },
  { label: "In 30 days", days: 30 },
  { label: "In 90 days", days: 90 },
  { label: "In a year", days: 365 },
];

const day = (seconds: number) =>
  new Date(seconds * 1000).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });

const field = "h-8 w-full min-w-0 rounded-md border bg-background px-2 text-sm text-foreground";

function Made({ apiKey, onDone }: { apiKey: string; onDone: () => void }) {
  const [copied, setCopied] = useState(false);
  const copy = () =>
    navigator.clipboard?.writeText(apiKey).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  return (
    <Notice>
      <span className="mb-2 block">Here's your key. Copy it now: it's shown this once.</span>
      <code className="mb-2 block font-mono text-xs break-all" data-testid="new-api-key">
        {apiKey}
      </code>
      <span className="flex gap-2">
        <Button size="sm" variant="outline" onClick={copy}>
          {copied ? "Copied" : "Copy"}
        </Button>
        <Button size="sm" variant="ghost" onClick={onDone}>
          Done
        </Button>
      </span>
    </Notice>
  );
}

function KeyForm({ have, onMade }: { have: string[]; onMade: (apiKey: string) => void }) {
  const [label, setLabel] = useState("");
  const [preset, setPreset] = useState<Preset>(have.includes("hosts.enroll") ? "register" : "pick");
  const [picked, setPicked] = useState<string[]>([]);
  const [days, setDays] = useState<number | null>(null);
  const [error, setError] = useState<ReactNode>("");
  const [busy, setBusy] = useState(false);
  const permissions = presetPermissions(preset, have, picked);

  const make = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const body: Record<string, unknown> = { label: label.trim(), permissions };
      if (days !== null) body.expires_at = new Date(Date.now() + days * 86_400_000).toISOString();
      const made = await post<{ api_key: string }>("/auth/api-keys", body);
      setLabel("");
      setPicked([]);
      onMade(made.api_key);
    } catch (err) {
      setError(problem(err));
    }
    setBusy(false);
  };

  return (
    <form onSubmit={make} className="grid gap-3" aria-label="New API key">
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <div className="grid gap-1.5">
        <Label htmlFor="key-label">What it's for</Label>
        <Input id="key-label" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="laptop, ci, my agent" />
      </div>
      <div className="grid gap-1.5">
        <Label htmlFor="key-preset">What it may do</Label>
        <select id="key-preset" value={preset} onChange={(e) => setPreset(e.target.value as Preset)} className={field}>
          {have.includes("hosts.enroll") ? <option value="register">Register hosts</option> : null}
          <option value="agent">Agent: everything I have</option>
          <option value="pick">Let me pick</option>
        </select>
      </div>
      {preset === "pick" ? (
        <fieldset className="grid gap-1 sm:grid-cols-2" aria-label="Permissions">
          {have.map((p) => (
            <label key={p} className="flex cursor-pointer items-center gap-2 font-mono text-xs">
              <input
                type="checkbox"
                name="permission"
                value={p}
                checked={picked.includes(p)}
                onChange={(e) => setPicked((all) => (e.target.checked ? [...all, p] : all.filter((x) => x !== p)))}
                className="accent-primary"
              />
              {p}
            </label>
          ))}
        </fieldset>
      ) : (
        <p className="font-mono text-xs text-muted-foreground">{permissions.join(", ")}</p>
      )}
      <div className="grid gap-1.5">
        <Label htmlFor="key-expiry">Runs out</Label>
        <select
          id="key-expiry"
          value={days ?? ""}
          onChange={(e) => setDays(e.target.value === "" ? null : Number(e.target.value))}
          className={field}
        >
          {EXPIRY.map((x) => (
            <option key={x.label} value={x.days ?? ""}>
              {x.label}
            </option>
          ))}
        </select>
      </div>
      <p className="text-xs text-muted-foreground">
        A key never does more than your account can at the time: when your membership ends, so does what the key can do.
      </p>
      <Button type="submit" variant="outline" disabled={busy || permissions.length === 0}>
        Make a key
      </Button>
    </form>
  );
}

function KeyRow({ apiKey: k, onRevoked }: { apiKey: ApiKey; onRevoked: () => void }) {
  const [error, setError] = useState<ReactNode>("");
  const revoke = () =>
    del(`/auth/api-keys/${encodeURIComponent(k.id)}`).then(onRevoked, (err: Error) => setError(problem(err)));
  return (
    <li className="border-b py-3 last:border-b-0" data-testid="api-key">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium">{k.label || "Unnamed key"}</span>
        <Button size="sm" variant="ghost" onClick={revoke}>
          Revoke
        </Button>
      </div>
      <p className="font-mono text-xs break-words text-muted-foreground">{k.permissions.join(", ")}</p>
      <p className="text-xs text-muted-foreground">
        Made {day(k.created_at)}
        {k.last_used_at ? ` · last used ${day(k.last_used_at)}` : " · never used"}
        {k.expires_at ? ` · runs out ${day(k.expires_at)}` : ""}
      </p>
      {k.legacy ? (
        <p className="mt-1 text-xs text-drift">
          Made before keys carried permissions, so it can only register hosts (hosts.enroll). Make a new key for anything
          else.
        </p>
      ) : null}
      {error ? <ErrorNote>{error}</ErrorNote> : null}
    </li>
  );
}

/** The account's keys and the form for a new one, for an account that may manage them. */
export function ApiKeys({ have }: { have: string[] }) {
  const [keys, setKeys] = useState<ApiKey[] | null>(null);
  const [error, setError] = useState<ReactNode>("");
  const [made, setMade] = useState("");
  const may = have.includes("api_keys.manage");

  const load = useCallback(async () => {
    try {
      setKeys((await get<{ api_keys: ApiKey[] }>("/auth/api-keys")).api_keys);
    } catch (err) {
      setError(problem(err));
    }
  }, []);
  useEffect(() => {
    if (may) void load();
  }, [may, load]);

  return (
    <Card className="mb-8 gap-0 rounded-lg py-5 shadow-none" aria-label="API keys">
      <CardContent className="px-5">
        <h3 className="mb-3">API keys</h3>
        {!may ? (
          <p className="text-muted-foreground">
            API keys come with a membership (they need api_keys.manage). Start one from the plans and come back here.
          </p>
        ) : (
          <>
            <p className="mb-3 text-muted-foreground">
              For registering your own machines as hosts, your coding agent or a script. Each key does only what you
              give it.
            </p>
            {error ? <ErrorNote>{error}</ErrorNote> : null}
            {made ? <Made apiKey={made} onDone={() => setMade("")} /> : null}
            {keys && keys.length > 0 ? (
              <ul className="mb-4" aria-label="Your API keys">
                {keys.map((k) => (
                  <KeyRow key={k.id} apiKey={k} onRevoked={() => void load()} />
                ))}
              </ul>
            ) : keys ? (
              <p className="mb-4 text-sm text-muted-foreground">No keys yet.</p>
            ) : null}
            <KeyForm
              have={have}
              onMade={(apiKey) => {
                setMade(apiKey);
                void load();
              }}
            />
          </>
        )}
      </CardContent>
    </Card>
  );
}
