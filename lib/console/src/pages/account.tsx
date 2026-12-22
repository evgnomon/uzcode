// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Pill } from "@/components/console";
import { KeyLegend } from "@/components/kbd";
import { ErrorNote, Notice, problem, Section } from "@/components/layout";
import { TEAM_PRICE } from "@/content";
import { apiUrl, goTo, isMember, post, useMe, type Me } from "@/lib/api";
import { daysLeft, locked, plural } from "@/lib/membership";
import { safeNext } from "@/lib/safe-next";
import { ApiKeys } from "@/pages/api-keys";
import { UsernameField } from "@/pages/auth";
import { Link, navigate, useLocation } from "@/lib/router";

const date = (iso: string) =>
  new Date(iso).toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

/** Paying for a membership: to checkout, or word that it opens soon. */
function Upgrade({ me, focus }: { me: Me; focus: boolean }) {
  const [error, setError] = useState<ReactNode>("");
  const [busy, setBusy] = useState(false);
  const upgrade = async () => {
    setBusy(true);
    setError("");
    try {
      await goTo("/billing/checkout");
    } catch (err) {
      setError(problem(err));
      setBusy(false);
    }
  };
  if (!me.billing) return <Notice>Payments open very soon. We'll let you know by email.</Notice>;
  return (
    <>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      <Button autoFocus={focus} disabled={busy} onClick={() => void upgrade()} data-testid="upgrade">
        Upgrade for {TEAM_PRICE.amount} a month
      </Button>
    </>
  );
}

/**
 * The membership: in its trial with the days left, paid, waived, or over,
 * and the way to pay for it (ADR-0003). `upgrade`: sent here to upgrade.
 */
function Plan({ me, upgrade }: { me: Me; upgrade: boolean }) {
  const [error, setError] = useState<ReactNode>("");
  const m = me.membership;
  const sub = me.subscription;
  if (m?.state === "trial") {
    return (
      <>
        <p className="mb-3 flex flex-wrap items-center gap-2">
          <Pill state="drift">Trial</Pill>
          {m.until ? `${plural(daysLeft(m.until), "day")} left, to ${date(m.until)}` : null}
        </p>
        <p className="mb-3 text-muted-foreground">
          Hosts, groups and workspaces are yours for the trial, and stop when it does; your hosts keep running. Upgrade
          now and nothing stops: paying starts when the trial ends, so you lose none of it.
        </p>
        <Upgrade me={me} focus={upgrade} />
      </>
    );
  }
  if (m?.state === "waived") {
    return (
      <p className="flex flex-wrap items-center gap-2">
        <Pill state="settled">Member</Pill>
        Everything a membership gives, with no end and nothing to pay.
      </p>
    );
  }
  if (m?.state === "none" || (!m && !me.subscribed)) {
    return (
      <>
        <p className="mb-3 flex flex-wrap items-center gap-2">
          <Pill state="failed">No membership</Pill>
          {m?.until ? `Ended on ${date(m.until)}` : null}
        </p>
        <p className="mb-3 text-muted-foreground">
          Hosts, groups and workspaces come with a membership, {TEAM_PRICE.amount} a month. Your account and your hosts stay
          as they are in the meantime.
        </p>
        <Upgrade me={me} focus={upgrade} />
      </>
    );
  }
  if (!sub) {
    return (
      <p className="flex flex-wrap items-center gap-2">
        <Pill state="settled">Member</Pill>
        {m?.until ? `Paid to ${date(m.until)}` : null}
      </p>
    );
  }
  const pastDue = sub.status === "past_due";
  const manage = () => goTo("/billing/portal").catch((err: Error) => setError(problem(err)));
  return (
    <>
      <p className="mb-3 flex flex-wrap items-center gap-2">
        <Pill state={pastDue ? "drift" : "settled"}>Member</Pill>
        {TEAM_PRICE.amount} a month
        <span className="text-muted-foreground capitalize">({sub.status.replace("_", " ")})</span>
      </p>
      {pastDue ? <Notice>Your last payment didn't go through. Update your card to keep your membership on.</Notice> : null}
      {sub.currentPeriodEnd ? (
        <p className="mb-3 text-muted-foreground">
          {sub.cancelAtPeriodEnd ? "Ends on" : "Renews on"} {date(sub.currentPeriodEnd)}
        </p>
      ) : null}
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {me.billing ? (
        <Button variant="outline" onClick={manage}>
          Manage billing
        </Button>
      ) : null}
    </>
  );
}

/** Why you're here: a page you opened needs a membership you haven't got. */
function Locked({ me }: { me: Me }) {
  const until = me.membership?.until;
  return (
    <Notice>
      <span data-testid="locked">
        Hosts, groups and workspaces need a membership, and{" "}
        {until ? `yours ended on ${date(until)}` : "your account hasn't got one"}. Nothing was deleted: your hosts keep
        running and calling home, and everything is where you left it once you upgrade.
      </span>
    </Notice>
  );
}

/**
 * For an account from before usernames: it picks one, once. Sent here by a
 * login for another site, it goes on with it after (`next`).
 */
function PickUsername({ refresh, next }: { refresh: () => Promise<void>; next: string | null }) {
  const [username, setUsername] = useState("");
  const [error, setError] = useState<ReactNode>("");
  const [busy, setBusy] = useState(false);
  const pick = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await post("/account/username", { username });
      await refresh();
      if (next) navigate(safeNext(next, "/account", apiUrl()), { replace: true });
    } catch (err) {
      setError(problem(err));
    }
    setBusy(false);
  };
  return (
    <Card className="mb-8 gap-0 rounded-lg py-5 shadow-none">
      <CardContent className="px-5">
        <h3 className="mb-3">Pick a username</h3>
        <p className="mb-3 text-muted-foreground">
          Your account doesn't have one yet. You'll need it to log in with uzcode.ai elsewhere, like our git.
        </p>
        {error ? <ErrorNote>{error}</ErrorNote> : null}
        <form onSubmit={pick} className="grid max-w-[380px] gap-3">
          <UsernameField value={username} onChange={setUsername} />
          <Button type="submit" variant="outline" disabled={busy}>
            Keep this username
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

export function Account() {
  const { me, refresh } = useMe();
  const { query } = useLocation();
  const justSubscribed = query.get("subscribed") === "1";
  // Sent here by a page that needs a membership (UPGRADE).
  const upgrade = query.get("upgrade") === "1";
  const out = locked(me?.membership);

  useEffect(() => {
    if (me && !me.user) navigate("/login?next=/account", { replace: true });
  }, [me]);
  // Back from Stripe, the webhook may land a moment after us: look again
  // every two seconds, for a minute.
  const [checks, setChecks] = useState(0);
  useEffect(() => {
    if (!justSubscribed || me?.subscribed || checks >= 30) return;
    const t = setTimeout(() => void refresh().then(() => setChecks((n) => n + 1)), 2000);
    return () => clearTimeout(t);
  }, [justSubscribed, me, refresh, checks]);

  if (!me?.user) return null;
  return (
    <Section>
      <div className="wrap max-w-[680px]">
        <h1 className="mb-3 text-xl">Your account</h1>
        <p className="mb-3 text-muted-foreground">
          Logged in as{" "}
          {me.user.username ? (
            <>
              <span className="text-foreground">{me.user.username}</span> ({me.user.email})
            </>
          ) : (
            me.user.email
          )}
        </p>
        {justSubscribed && !me.subscribed ? (
          <Notice>Thanks! Your payment is being confirmed; this page catches up in a moment.</Notice>
        ) : null}
        {upgrade && out ? <Locked me={me} /> : null}
        {me.user.username ? null : <PickUsername refresh={refresh} next={query.get("next")} />}
        <Card className="mb-8 gap-0 rounded-lg py-5 shadow-none" aria-label="Membership" data-membership={me.membership?.state}>
          <CardContent className="px-5">
            <h3 className="mb-3">Membership</h3>
            <Plan me={me} upgrade={upgrade} />
          </CardContent>
        </Card>
        <ApiKeys have={me.permissions ?? []} />
        <h2 className="mb-3 text-base">Hosts</h2>
        {isMember(me) ? (
          <>
            <p className="mb-3 text-muted-foreground">
              Every host running the uzcode daemon can check in here, so you see which are up and how they're doing.
            </p>
            <Button asChild variant="outline" aria-keyshortcuts="o">
              <Link href="/hosts">
                Your hosts
                <KeyLegend k="o" />
              </Link>
            </Button>
          </>
        ) : (
          <p className="flex gap-2 text-muted-foreground">
            <Lock className="mt-1 size-3.5 shrink-0" aria-label="locked" />
            Your hosts keep running and calling home without a membership; you'll see them here again once you upgrade.
          </p>
        )}
      </div>
    </Section>
  );
}
