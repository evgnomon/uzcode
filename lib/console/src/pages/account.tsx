// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

import { useEffect } from "react";
import { Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Pill } from "@/components/console";
import { KeyLegend } from "@/components/kbd";
import { Notice, Section } from "@/components/layout";
import { TEAM_PRICE } from "@/content";
import { apiUrl, isMember, useMe, type Me } from "@/lib/api";
import { accountUrl, membershipUrl } from "@/lib/login";
import { daysLeft, locked, plural } from "@/lib/membership";
import { AdminPasskeys } from "@/pages/admin-passkeys";
import { ApiKeys } from "@/pages/api-keys";
import { Link, navigate, useLocation } from "@/lib/router";

const date = (iso: string) =>
  new Date(iso).toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

/**
 * Paying for a membership: off to the membership page at clusterlean.com
 * (IAM's), where people pay, and back here.
 */
function Upgrade({ focus }: { focus: boolean }) {
  return (
    <Button asChild autoFocus={focus} data-testid="upgrade">
      <a href={membershipUrl(apiUrl(), "/account")}>Become a member for {TEAM_PRICE.amount} a month</a>
    </Button>
  );
}

/**
 * The membership: in its trial with the days left, paid, waived, or over,
 * and the way to pay for it (ADR-0003). `upgrade`: sent here to upgrade.
 */
function Plan({ me, upgrade }: { me: Me; upgrade: boolean }) {
  const m = me.membership;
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
        <Upgrade focus={upgrade} />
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
        <Upgrade focus={upgrade} />
      </>
    );
  }
  return (
    <>
      <p className="mb-3 flex flex-wrap items-center gap-2">
        <Pill state="settled">Member</Pill>
        {TEAM_PRICE.amount} a month{m?.until ? `, paid to ${date(m.until)}` : null}
      </p>
      <p className="mb-3 text-muted-foreground">
        Your card, your invoices and cancelling are on your membership page at clusterlean.com.
      </p>
      <Button asChild variant="outline">
        <a href={membershipUrl(apiUrl(), "/account")}>Your membership at clusterlean.com</a>
      </Button>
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

export function Account() {
  const { me } = useMe();
  const { query } = useLocation();
  // Sent here by a page that needs a membership (UPGRADE).
  const upgrade = query.get("upgrade") === "1";
  const out = locked(me?.membership);

  useEffect(() => {
    if (me && !me.user) navigate("/login?next=/account", { replace: true });
  }, [me]);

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
        {upgrade && out ? <Locked me={me} /> : null}
        <Card className="mb-8 gap-0 rounded-lg py-5 shadow-none" aria-label="Membership" data-membership={me.membership?.state}>
          <CardContent className="px-5">
            <h3 className="mb-3">Membership</h3>
            <Plan me={me} upgrade={upgrade} />
          </CardContent>
        </Card>
        <ApiKeys have={me.permissions ?? []} />
        <AdminPasskeys have={me.permissions ?? []} label={me.user.username ?? me.user.email} />
        <h2 className="mb-3 text-base">Your data</h2>
        <p className="mb-3 text-muted-foreground">
          Your account lives at clusterlean.com. See everything we keep on you there, download it as one file, or delete
          your account and all of it with it, whenever you like.
        </p>
        <div className="mb-8 flex flex-wrap gap-2">
          <Button asChild variant="outline" data-testid="your-data">
            <a href={accountUrl(apiUrl())}>See and download your data</a>
          </Button>
          <Button asChild variant="outline" data-testid="delete-account">
            <a href={accountUrl(apiUrl(), "delete")}>Delete your account</a>
          </Button>
        </div>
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
