// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

import { Button } from "@/components/ui/button";
import { Section } from "@/components/layout";
import { CONTACT } from "@/content";
import { useMe } from "@/lib/api";
import { Link, useLocation } from "@/lib/router";
import { accessAsk, accessNeeded } from "@/lib/access";

/**
 * "You need access": where the API sends someone without the permission a
 * thing needs, e.g. logging in to git.clusterlean.com (`login.forgejo`).
 * It says what's missing and how to get it; nothing was made for them.
 */
export function Access() {
  const { me } = useMe();
  const { query } = useLocation();
  const { missing, site, way } = accessNeeded(query);
  const mail = `${CONTACT}?${accessAsk(missing, site, me?.user?.email)}`;
  return (
    <Section>
      <div className="wrap max-w-[680px]" data-testid="access">
        <h1 className="mb-3 text-xl">You need access</h1>
        <p className="mb-3 text-muted-foreground">
          {site ? <>Logging in to <span className="text-foreground">{site}</span></> : "That"} needs
          {missing ? (
            <>
              {" "}
              the permission <code className="text-foreground">{missing}</code>
            </>
          ) : (
            " a permission"
          )}
          , and your account hasn't got it yet. Nothing's wrong with your account, and nothing was made for you there.
        </p>
        <p className="mb-6 text-muted-foreground">{way}</p>
        <div className="flex flex-wrap gap-3">
          <Button asChild>
            <a href={mail}>Ask us for access</a>
          </Button>
          <Button asChild variant="outline">
            <Link href={me?.user ? "/account" : "/login"}>{me?.user ? "Your account" : "Log in"}</Link>
          </Button>
        </div>
      </div>
    </Section>
  );
}
