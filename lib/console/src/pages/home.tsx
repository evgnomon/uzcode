// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The landing page, a scroll-through presentation: one screen per idea, each
// adding one thing. Beside the words, a hand-drawn sketch shows the same idea
// without any (src/components/sketches.tsx), all of them one story: your
// studio's booking page, on a server of yours. The one accent colour
// (primary) is only for what's yours: your machines, your page's booked
// slots and "Sovereign by design."

import { useEffect, useRef, type ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { Button } from "@/components/ui/button";
import { KeyLegend } from "@/components/kbd";
import { Section } from "@/components/layout";
import {
  AgentSketch,
  CloseSketch,
  DELAY,
  FreedomSketch,
  MachinesSketch,
  ProblemSketch,
  StartSketch,
  TurnSketch,
  WorkSketch,
} from "@/components/sketches";
import { FAQS, REPO_URL, STORY } from "@/content";
import { useMe } from "@/lib/api";
import { Link } from "@/lib/router";
import { cn } from "@/lib/utils";

/**
 * Marks a screen pending until it scrolls into view, so its .reveal parts
 * come in then (src/index.css). A screen already in view, reduced motion and
 * no JavaScript all leave everything showing.
 */
function useReveal<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el || !("IntersectionObserver" in window) || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const box = el.getBoundingClientRect();
    if (box.top < innerHeight * 0.75 && box.bottom > 0) return;
    el.dataset.reveal = "pending";
    const seen = new IntersectionObserver(
      ([entry]) => {
        if (!entry?.isIntersecting) return;
        el.dataset.reveal = "shown";
        seen.disconnect();
      },
      { rootMargin: "0px 0px -25% 0px" },
    );
    seen.observe(el);
    return () => seen.disconnect();
  }, []);
  return ref;
}

/** One screen: the words on one side, what they show on the other. */
function Screen({ head, children, visual }: { head: ReactNode; children?: ReactNode; visual?: ReactNode }) {
  const ref = useReveal<HTMLElement>();
  return (
    <section ref={ref} data-screen className="flex items-center py-16 md:min-h-[calc(100svh-2.25rem)] md:py-20">
      <div className={cn("wrap grid items-center gap-10 md:gap-16", visual && "md:grid-cols-2")}>
        <div>
          {head}
          {children}
        </div>
        {visual}
      </div>
    </section>
  );
}

const H2 = ({ children }: { children: ReactNode }) => (
  <h2 className="max-w-[18ch] text-[clamp(26px,4vw,40px)] leading-[1.15] font-semibold tracking-[-0.02em]">{children}</h2>
);

const Body = ({ children }: { children: ReactNode }) => (
  <p className="mt-5 max-w-[46ch] text-base text-muted-foreground sm:text-lg">{children}</p>
);

/** Where a screen's sketch goes: under the words on phones, beside them on wider screens. The words carry the meaning, so it's hidden from screen readers. */
const Stage = ({ children }: { children: ReactNode }) => (
  <div aria-hidden="true" className="w-full max-w-md md:justify-self-end">
    {children}
  </div>
);

function Cta() {
  const { me } = useMe();
  return (
    <Button asChild aria-keyshortcuts={me?.user ? "a" : "s"}>
      <Link href={me?.user ? "/account" : "/signup"}>
        {me?.user ? "Go to your account" : "Get started free"}
        <KeyLegend k={me?.user ? "a" : "s"} />
      </Link>
    </Button>
  );
}

/**
 * The first screen, a screen tall everywhere: the cheetah over the words
 * across the middle 80% of the page, centred, and the
 * buttons in its bottom eighth.
 */
function Hero() {
  const { hero } = STORY;
  return (
    <section data-screen className="flex min-h-[calc(100svh-2.25rem)] flex-col">
      <div className="mx-auto flex w-[80%] flex-1 flex-col justify-center py-12 text-center">
        <img
          src="/cheetah.svg"
          alt="uzcode"
          width={2152}
          height={1888}
          className="mx-auto mb-[clamp(16px,2.5vw,48px)] h-[clamp(140px,30svh,440px)] w-auto"
        />
        <h1 className="text-[clamp(26px,3.8vw,108px)] leading-[1.1] font-semibold tracking-[-0.02em]">
          {hero.title} <span className="block text-primary">{hero.owned}</span>
        </h1>
        <p className="mt-6 text-[clamp(16px,1.5vw,26px)] text-muted-foreground">{hero.sub}</p>
      </div>
      <div className="flex min-h-[calc((100svh-2.25rem)/8)] flex-wrap items-center justify-center gap-3 px-4 pb-4">
        <Cta />
        <Button asChild variant="outline" aria-keyshortcuts="p">
          <Link href="/pricing">
            See pricing
            <KeyLegend k="p" />
          </Link>
        </Button>
        <Button asChild variant="outline">
          <a href={REPO_URL}>Modify the code</a>
        </Button>
      </div>
    </section>
  );
}

/** A screen of the story: its title, its words and its sketch. */
function Slide({ story, sketch }: { story: { title: string; body: string }; sketch: ReactNode }) {
  return (
    <Screen head={<H2>{story.title}</H2>} visual={<Stage>{sketch}</Stage>}>
      <Body>{story.body}</Body>
    </Screen>
  );
}

function How() {
  const { how } = STORY;
  return (
    <Screen head={<h2 className="text-sm font-medium text-muted-foreground">{how.eyebrow}</h2>}>
      <ol className="mt-8 grid gap-6 md:grid-cols-3 md:gap-10">
        {how.steps.map((s, i) => (
          <li key={s} className={cn("reveal", DELAY[i])}>
            <span className="mb-4 inline-grid size-7 place-items-center border border-border-strong font-mono text-xs text-muted-foreground">
              {i + 1}
            </span>
            <p className="max-w-[22ch] text-[clamp(20px,2.6vw,26px)] leading-[1.25] font-semibold tracking-[-0.01em]">{s}</p>
          </li>
        ))}
      </ol>
    </Screen>
  );
}

function Close() {
  return (
    <Screen
      head={<H2>{STORY.close.title}</H2>}
      visual={
        <Stage>
          <CloseSketch />
        </Stage>
      }
    >
      <div className="mt-8">
        <Cta />
      </div>
    </Screen>
  );
}

export function Faqs() {
  return (
    <Section>
      <div className="wrap max-w-[680px]">
        <h2 className="mb-3 text-base">Questions</h2>
        {/* <details> rather than an accordion, so the answers are in the page's HTML for anything reading it. */}
        {FAQS.map((f) => (
          <details key={f.q} className="group border-b">
            <summary className="flex cursor-pointer list-none items-start justify-between gap-4 py-4 text-sm font-medium outline-none hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
              {f.q}
              <ChevronDown className="pointer-events-none size-4 shrink-0 translate-y-0.5 text-muted-foreground transition-transform duration-200 group-open:rotate-180" />
            </summary>
            <p className="pb-4 text-sm text-muted-foreground">{f.a}</p>
          </details>
        ))}
      </div>
    </Section>
  );
}

export function Home() {
  return (
    <div>
      <Hero />
      <Slide story={STORY.problem} sketch={<ProblemSketch />} />
      <Slide story={STORY.turn} sketch={<TurnSketch />} />
      <Slide story={STORY.machines} sketch={<MachinesSketch />} />
      <Slide story={STORY.work} sketch={<WorkSketch />} />
      <Slide story={STORY.agent} sketch={<AgentSketch />} />
      <Slide story={STORY.freedom} sketch={<FreedomSketch />} />
      <Slide story={STORY.start} sketch={<StartSketch />} />
      <How />
      <Close />
      <Faqs />
    </div>
  );
}
