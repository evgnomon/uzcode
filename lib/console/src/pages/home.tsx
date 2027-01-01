// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The landing page, a scroll-through presentation: one screen per idea, each
// adding one thing. Beside the words, a hand-drawn sketch shows the same idea
// without any (src/components/sketches.tsx), all of them one story: your
// studio's booking page, on a server of yours. The one accent colour
// (primary) is only for what's yours: your machines, your page's booked
// slots and "Unstoppable."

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
import { FAQS, STORY } from "@/content";
import { useMe } from "@/lib/api";
import { links } from "@/lib/links";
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
 * The first screen, a screen tall everywhere: the words on the left and the
 * cheetah, over half the page wide, on the right; the notes the stars point
 * at in three columns along the bottom. Everything is sized in vw, so the
 * screen keeps its look at any width; below lg the cheetah goes on top and
 * it all stacks.
 */
function Hero() {
  const { hero } = STORY;
  const { me } = useMe();
  return (
    <section
      data-screen
      className="flex min-h-[calc(100svh-2.25rem)] flex-col overflow-x-clip px-[max(1rem,2.3vw)] pb-[max(1rem,0.6vw)] text-[clamp(16px,1.28vw,48px)] leading-[1.55]"
    >
      <div className="grid flex-1 items-start gap-8 lg:grid-cols-[minmax(0,1fr)_54vw] lg:gap-0">
        <img
          src="/cheetah.svg"
          alt="uzcode"
          width={2152}
          height={1888}
          className="mx-auto mt-6 h-auto w-full max-w-md lg:order-last lg:mt-0 lg:max-w-none lg:translate-x-[2.8vw]"
        />
        <div className="lg:pt-[2vw]">
          <h1 className="max-w-[9em] font-sans text-[2.2em] leading-[1.1] font-semibold tracking-[-0.02em]">
            {hero.title} <span className="block text-primary">{hero.owned}</span>
          </h1>
          <ul className="mt-[0.97em] max-w-[25.4em]">
            {hero.losses.map(([lose, then]) => (
              <li key={lose} className="text-[color-mix(in_srgb,var(--foreground)_40%,var(--muted-foreground))]">
                <span className="font-semibold text-foreground">{lose}</span> {then}
              </li>
            ))}
          </ul>
          <div className="mt-[1.63em] flex flex-wrap items-center gap-x-[0.1em] gap-y-2">
            <Button asChild className="h-[2.7em] rounded-none px-[1.375em] text-[length:inherit] font-normal tracking-[-0.02em]" aria-keyshortcuts={me?.user ? "a" : "s"}>
              <Link href={me?.user ? "/account" : "/signup"}>{me?.user ? "Go to your account" : hero.start}</Link>
            </Button>
            <Button asChild variant="ghost" className="h-[2.7em] rounded-none px-[1.375em] text-[length:inherit] font-normal tracking-[-0.02em]">
              <a href={links().repo}>{hero.inside}</a>
            </Button>
          </div>
        </div>
      </div>
      <div className="mt-10 grid gap-4 text-[max(12px,0.73em)] leading-[1.5] text-[color-mix(in_srgb,var(--foreground)_15%,var(--muted-foreground))] lg:mt-[1.5vw] lg:-mr-[2vw] lg:grid-cols-3 lg:gap-x-[2.8vw]">
        {hero.notes.map((n) => (
          <p key={n}>{n}</p>
        ))}
      </div>
    </section>
  );
}

/** What uzcode is, said plainly before the story starts. */
function What() {
  return (
    <Screen head={<H2>{STORY.what.title}</H2>}>
      <Body>{STORY.what.body}</Body>
    </Screen>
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

function Faqs() {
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
      <What />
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
