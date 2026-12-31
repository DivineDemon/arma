import Link from "next/link";
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Cpu,
  FileCode2,
  GitPullRequest,
  Lock,
  ShieldCheck,
} from "lucide-react";
import { ArmaLogo } from "@/components/arma-logo";
import { CliShowcase } from "@/components/cli-showcase";
import { CopyCommand } from "@/components/copy-command";
import { DitherCanvas } from "@/components/dither-canvas";
import { DitherGlyph, type DitherGlyphKind } from "@/components/dither-glyph";
import { QuickstartDialog } from "@/components/quickstart-dialog";
import { Reveal } from "@/components/reveal";
import { ThemeToggle } from "@/components/theme-toggle";
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import {
  COMPARISON_ROWS,
  FAQ_ITEMS,
  GITHUB_URL,
  SECURITY_INVARIANTS,
  SITE_CONFIG,
  WORKSPACE_CRATES,
} from "@/lib/site";

const PIPELINE_STEPS = [
  { step: "01", label: "CLI / Local Control", detail: "Explicit grants & spend policy" },
  { step: "02", label: "TaskRoot & WAL Journal", detail: "Append-only SQLite lineage" },
  { step: "03", label: "Router & Quota Ledger", detail: "FreeOnly default · atomic caps" },
  { step: "04", label: "Isolated Runtime", detail: "openat2 · worktrees · zero SSRF" },
  { step: "05", label: "Independent Proof", detail: "Acceptance criteria & evidence" },
];

export default function HomePage() {
  return (
    <div className="flex min-h-screen flex-col">
      {/* Sticky Precision Top Bar */}
      <header className="sticky top-0 z-40 border-b border-border bg-background/95 backdrop-blur-sm transition-colors duration-300">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
          <Link
            href="/"
            className="group inline-flex items-center gap-2.5 text-foreground transition-opacity duration-200 hover:opacity-90"
          >
            <ArmaLogo
              className="size-8 transition-transform duration-300 ease-out group-hover:rotate-12"
              variant="mono"
            />
            <span className="font-display text-xl font-extrabold tracking-[-0.04em]">
              arma
            </span>
          </Link>

          <nav
            aria-label="Primary navigation"
            className="hidden items-center gap-7 text-xs text-muted-foreground md:flex"
          >
            <a href="#invariants" className="transition-colors duration-150 hover:text-foreground">
              Invariants
            </a>
            <a href="#cli" className="transition-colors duration-150 hover:text-foreground">
              Offline CLI
            </a>
            <a href="#architecture" className="transition-colors duration-150 hover:text-foreground">
              Architecture
            </a>
            <a href="#compare" className="transition-colors duration-150 hover:text-foreground">
              Compare
            </a>
            <a href="#faq" className="transition-colors duration-150 hover:text-foreground">
              FAQ
            </a>
          </nav>

          <div className="flex items-center gap-2">
            <ThemeToggle />
            <Button asChild variant="default" size="sm">
              <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer">
                GitHub
                <ArrowUpRight className="size-3.5 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
              </a>
            </Button>
          </div>
        </div>
      </header>

      <main id="main-content" className="flex-1">
        {/* HERO SECTION — Solid readable surfaces, equal-height boxes, equal-height buttons */}
        <section
          aria-labelledby="hero-heading"
          className="border-b border-border bg-background"
        >
          <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6 sm:py-16 lg:py-20">
            <div className="grid w-full items-stretch gap-6 lg:grid-cols-12">
              {/* Left Hero Box — Clean border, zero offset shadow, stretches to match right box */}
              <div className="flex h-full min-w-0 flex-col justify-between rounded-md border border-border bg-card p-6 sm:p-8 lg:col-span-7 lg:p-9">
                <div>
                  <div className="mb-5 flex flex-wrap items-center gap-2">
                    <Badge variant="signal">Fail-Closed by Default</Badge>
                    <Badge variant="default">
                      Rust {SITE_CONFIG.msrv} · Ed. {SITE_CONFIG.edition}
                    </Badge>
                    <Badge variant="ok">Open Source · Contributions Welcome</Badge>
                  </div>

                  <h1
                    id="hero-heading"
                    className="font-display text-4xl font-extrabold leading-[1.04] tracking-[-0.035em] sm:text-5xl lg:text-[52px]"
                  >
                    Contain your agents.
                    <br />
                    Own the harness.
                  </h1>

                  <p className="mt-5 text-sm leading-[1.72] text-muted-foreground sm:text-[15px]">
                    <strong className="font-semibold text-foreground">arma</strong> is
                    a standalone, local-first, CLI-first{" "}
                    <strong className="font-medium text-foreground">
                      Rust engineering harness
                    </strong>{" "}
                    for coordinating coding work across AI models on your own
                    computer. Built in the open under{" "}
                    <strong className="font-medium text-foreground">
                      {SITE_CONFIG.license}
                    </strong>{" "}
                    and open to community contributions, it enforces{" "}
                    <code className="rounded-sm bg-secondary px-1.5 py-0.5 text-foreground">
                      SpendLimit::FreeOnly
                    </code>{" "}
                    by default, kernel-enforced filesystem confinement, SSRF-blocked
                    egress, and canonical SQLite WAL audit evidence.
                  </p>
                </div>

                <div className="mt-8 space-y-4">
                  {/* Exact equal-height & equal-width primary CTA pair */}
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <QuickstartDialog className="h-11 w-full" />
                    <Button
                      asChild
                      variant="outline"
                      size="lg"
                      className="h-11 w-full"
                    >
                      <a
                        href={GITHUB_URL}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        <GitPullRequest className="size-4" />
                        <span>Contribute on GitHub</span>
                        <ArrowUpRight className="size-4 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
                      </a>
                    </Button>
                  </div>

                  <CopyCommand
                    command="cargo run -p arma-cli -- route dry-run tests/fixtures/route_sim/scenario.json"
                    className="bg-background"
                  />
                </div>
              </div>

              {/* Right Hero Box — Matches left box height exactly, houses live Bayer reticle canvas */}
              <aside
                aria-label="arma system specification plate"
                className="flex h-full w-full min-w-0 flex-col justify-between rounded-md border border-border bg-card overflow-hidden lg:col-span-5"
              >
                <div className="flex items-center justify-between gap-3 border-b border-border bg-muted px-4 py-2.5 text-[11px] uppercase tracking-[0.08em] text-muted-foreground whitespace-nowrap">
                  <span>SPEC // ARMA-01</span>
                  <span className="inline-flex items-center gap-1.5 text-chart-2">
                    <span className="size-1.5 rounded-full bg-chart-2 animate-pulse" />
                    OFFLINE VERIFIABLE
                  </span>
                </div>

                {/* Live animated 1-bit Bayer radar & emblem visual stage (no text overlay) */}
                <div className="relative flex flex-1 min-h-[260px] items-center justify-center bg-background overflow-hidden">
                  <DitherCanvas
                    mode="reticle"
                    pixelScale={3}
                    className="absolute inset-0"
                  />
                  <div className="relative z-10 flex items-center justify-center rounded-full bg-background/90 p-3 border border-border/60 transition-transform duration-500 ease-out hover:scale-105">
                    <ArmaLogo className="size-40 sm:size-44" variant="mono" />
                  </div>
                </div>

                <dl className="grid grid-cols-2 border-t border-border bg-card text-xs">
                  <div className="border-r border-b border-border p-3.5">
                    <dt className="text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                      Default Spend
                    </dt>
                    <dd className="mt-1 font-semibold text-foreground">
                      FreeOnly (0.00)
                    </dd>
                  </div>
                  <div className="border-b border-border p-3.5">
                    <dt className="text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                      Memory Safety
                    </dt>
                    <dd className="mt-1 font-semibold text-foreground">
                      unsafe = forbid
                    </dd>
                  </div>
                  <div className="border-r border-border p-3.5">
                    <dt className="text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                      Durable Store
                    </dt>
                    <dd className="mt-1 font-semibold text-foreground">
                      SQLite WAL + FTS5
                    </dd>
                  </div>
                  <div className="p-3.5">
                    <dt className="text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                      License
                    </dt>
                    <dd className="mt-1 font-semibold text-foreground">
                      GPL-3.0 · Open Source
                    </dd>
                  </div>
                </dl>
              </aside>
            </div>

            {/* Full-Width Animated Bayer Topographic Art Ribbon (Pure visual, zero text) */}
            <div className="mt-6 h-12 w-full overflow-hidden rounded-md border border-border bg-background">
              <DitherCanvas mode="terrain" pixelScale={3} />
            </div>
          </div>
        </section>

        {/* FULL-WIDTH METRIC BAR */}
        <section
          aria-label="Engineering baseline"
          className="border-b border-border bg-card"
        >
          <div className="mx-auto grid max-w-6xl grid-cols-2 divide-y divide-border sm:grid-cols-4 sm:divide-x sm:divide-y-0 px-4 sm:px-6">
            <div className="py-6 sm:pr-6">
              <div className="font-display text-2xl font-extrabold">7 Crates</div>
              <p className="mt-1 text-xs text-muted-foreground">
                Modular Rust workspace with a pure I/O-free domain boundary
              </p>
            </div>
            <div className="py-6 sm:px-6">
              <div className="font-display text-2xl font-extrabold text-signal">
                $0 Default
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Fails closed on unknown, stale, or unapproved pricing
              </p>
            </div>
            <div className="py-6 sm:px-6">
              <div className="font-display text-2xl font-extrabold">0 Cloud</div>
              <p className="mt-1 text-xs text-muted-foreground">
                Runs locally on your disk with zero compulsory backend
              </p>
            </div>
            <div className="py-6 sm:pl-6">
              <div className="font-display text-2xl font-extrabold">GPL-3.0 OSS</div>
              <p className="mt-1 text-xs text-muted-foreground">
                Open source, formally verified with TLA+ / Lean, open to PRs
              </p>
            </div>
          </div>
        </section>

        {/* SECTION 1: NON-NEGOTIABLE INVARIANTS + OPEN SOURCE CARD (Full max-w-6xl width) */}
        <section
          id="invariants"
          aria-labelledby="invariants-heading"
          className="mx-auto max-w-6xl px-4 py-16 sm:px-6 sm:py-20"
        >
          <Reveal>
            <div className="grid gap-4 lg:grid-cols-12 lg:items-end">
              <div className="lg:col-span-7">
                <Badge variant="outline">01 // Security &amp; Product Contract</Badge>
                <h2
                  id="invariants-heading"
                  className="mt-3 font-display text-3xl font-bold tracking-[-0.03em] sm:text-4xl"
                >
                  Five non-negotiable invariants.
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-muted-foreground lg:col-span-5 lg:text-right">
                Every requirement is enforced at the runtime and ledger boundary—never
                delegated to prompt instructions or optimistic model self-reports.
              </p>
            </div>
          </Reveal>

          <div className="mt-8 grid gap-5 md:grid-cols-2 lg:grid-cols-3">
            {SECURITY_INVARIANTS.map((inv, idx) => (
              <Reveal key={inv.id} delayMs={idx * 60} className="h-full">
                <Card ditherStrip className="h-full hover:-translate-y-0.5">
                  <CardHeader>
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex flex-col gap-2">
                        <Badge variant={idx === 0 ? "signal" : "default"} className="w-fit">
                          {inv.code}
                        </Badge>
                        <span className="text-[11px] text-muted-foreground">
                          {inv.boundary}
                        </span>
                      </div>
                      <DitherGlyph kind={inv.id as DitherGlyphKind} />
                    </div>
                    <CardTitle className="pt-3">{inv.title}</CardTitle>
                    <CardDescription className="text-foreground/90">
                      {inv.summary}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="mt-auto border-t border-border pt-4 text-xs text-muted-foreground">
                    {inv.mechanism}
                  </CardContent>
                </Card>
              </Reveal>
            ))}

            {/* 6th Card: Open Source, Threat Model & Community Contributions — 100% Solid Readable Surface */}
            <Reveal delayMs={300} className="h-full">
              <Card ditherStrip className="h-full hover:-translate-y-0.5">
                <CardHeader>
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex flex-col gap-2">
                      <Badge variant="ok" className="w-fit">
                        OPEN SOURCE
                      </Badge>
                      <span className="text-[11px] text-muted-foreground">
                        GPL-3.0-only · Public Audit
                      </span>
                    </div>
                    <DitherGlyph kind="open-source" />
                  </div>
                  <CardTitle className="pt-3">
                    Built in the open. Contributions welcome.
                  </CardTitle>
                  <CardDescription className="text-foreground/90">
                    Every threat case, security proof, and roadmap gate lives in
                    the repository. Issues, PRs, security reviews, and provider
                    adapters are welcome.
                  </CardDescription>
                </CardHeader>
                <CardContent className="mt-auto grid grid-cols-1 gap-2 border-t border-border pt-4 sm:grid-cols-2">
                  <Button asChild variant="outline" size="sm" className="w-full">
                    <a
                      href={`${GITHUB_URL}/blob/main/docs/threat-model.md`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <ShieldCheck className="size-3.5 text-signal" />
                      Threat Model
                    </a>
                  </Button>
                  <Button asChild variant="default" size="sm" className="w-full">
                    <a
                      href={`${GITHUB_URL}/issues`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <GitPullRequest className="size-3.5" />
                      Contribute
                    </a>
                  </Button>
                </CardContent>
              </Card>
            </Reveal>
          </div>
        </section>

        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <Separator variant="dither" />
        </div>

        {/* SECTION 2: OFFLINE CLI SHOWCASE + HONEST STATUS (Full max-w-6xl width) */}
        <section
          id="cli"
          aria-labelledby="cli-heading"
          className="mx-auto max-w-6xl px-4 py-16 sm:px-6 sm:py-20"
        >
          <Reveal>
            <div className="mb-8 grid gap-4 lg:grid-cols-12 lg:items-end">
              <div className="lg:col-span-7">
                <Badge variant="outline">02 // Verifiable Today</Badge>
                <h2
                  id="cli-heading"
                  className="mt-3 font-display text-3xl font-bold tracking-[-0.03em] sm:text-4xl"
                >
                  Inspect routing &amp; state offline.
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-muted-foreground lg:col-span-5 lg:text-right">
                Run real deterministic dry-runs against fixture scenarios on your
                machine today—zero accounts, zero keys, zero network traffic.
              </p>
            </div>
          </Reveal>

          <Reveal delayMs={80}>
            <CliShowcase />
          </Reveal>

          <div className="mt-8 grid gap-5 md:grid-cols-2">
            <Reveal delayMs={100} className="h-full">
              <Card className="h-full">
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="size-4 text-chart-2" />
                    <CardTitle className="text-base">What works today</CardTitle>
                  </div>
                  <CardDescription>
                    Verified locally with Rust 1.89 on macOS and Linux.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-2.5 text-xs text-muted-foreground">
                  <p>
                    <strong className="text-foreground">route dry-run:</strong>{" "}
                    Evaluates model routing rules and prints every rejection reason.
                  </p>
                  <p>
                    <strong className="text-foreground">catalog:</strong> Displays
                    saved model prices and fact freshness without coercing unknown
                    prices to zero.
                  </p>
                  <p>
                    <strong className="text-foreground">
                      backup, verify, restore, migrate --dry-run, audit:
                    </strong>{" "}
                    Protects and replays canonical SQLite WAL state and evidence.
                  </p>
                  <p>
                    <strong className="text-foreground">
                      project export, team inspect, context inspect:
                    </strong>{" "}
                    Exports ARMA_PROJECT.md / AGENTS.md / skills while preserving
                    manual edits.
                  </p>
                </CardContent>
              </Card>
            </Reveal>

            <Reveal delayMs={160} className="h-full">
              <Card className="h-full">
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <Lock className="size-4 text-chart-3" />
                    <CardTitle className="text-base">
                      Transparent work in progress
                    </CardTitle>
                  </div>
                  <CardDescription>
                    arma does not disguise roadmap gates as finished features.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-2.5 text-xs text-muted-foreground">
                  <p>
                    <strong className="text-foreground">
                      Autonomous CLI task execution:
                    </strong>{" "}
                    No command launches a live coding agent yet; the engine is
                    currently exercised as a tested Rust library.
                  </p>
                  <p>
                    <strong className="text-foreground">
                      Provider adapters (Codex, OpenCode, Antigravity, OpenRouter):
                    </strong>{" "}
                    Behind opt-in Cargo feature flags (off by default) in{" "}
                    <code className="text-foreground">crates/cli/Cargo.toml</code>.
                  </p>
                  <p>
                    <strong className="text-foreground">Linux confinement:</strong>{" "}
                    Requires kernel 5.6+ <code className="text-foreground">openat2</code>;
                    sandboxes without it fail closed rather than silently degrading.
                  </p>
                </CardContent>
              </Card>
            </Reveal>
          </div>
        </section>

        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <Separator variant="dither" />
        </div>

        {/* SECTION 3: ARCHITECTURE & 7-CRATE WORKSPACE (Full max-w-6xl width) */}
        <section
          id="architecture"
          aria-labelledby="architecture-heading"
          className="mx-auto max-w-6xl px-4 py-16 sm:px-6 sm:py-20"
        >
          <Reveal>
            <div className="mb-8 grid gap-4 lg:grid-cols-12 lg:items-end">
              <div className="lg:col-span-7">
                <Badge variant="outline">03 // Modular Rust Workspace</Badge>
                <h2
                  id="architecture-heading"
                  className="mt-3 font-display text-3xl font-bold tracking-[-0.03em] sm:text-4xl"
                >
                  Seven crates. Strict boundaries.
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-muted-foreground lg:col-span-5 lg:text-right">
                Pure-Rust TLS (<code className="text-foreground">rustls</code>),
                locked dependencies, zero{" "}
                <code className="text-foreground">unsafe</code> code, and a strict
                pre-Tokio Linux namespace helper boundary.
              </p>
            </div>
          </Reveal>

          {/* Live Animated Bayer Telemetry Pipeline Canvas */}
          <Reveal delayMs={60}>
            <div className="mb-4 h-10 w-full overflow-hidden rounded-md border border-border bg-background">
              <DitherCanvas mode="pipeline" pixelScale={3} />
            </div>
          </Reveal>

          {/* 5-Stage Ownership Pipeline Strip */}
          <ol
            aria-label="arma execution ownership flow"
            className="mb-8 grid gap-3 sm:grid-cols-5"
          >
            {PIPELINE_STEPS.map((item, idx) => (
              <li
                key={item.step}
                className="flex flex-col justify-between rounded-md border border-border bg-card p-4 transition-all duration-200 hover:border-foreground/45 hover:-translate-y-0.5"
              >
                <div className="flex items-center justify-between text-[11px] font-semibold text-signal">
                  <span>{item.step}</span>
                  {idx < PIPELINE_STEPS.length - 1 ? (
                    <ArrowRight className="hidden size-3.5 text-muted-foreground sm:block" />
                  ) : (
                    <CheckCircle2 className="size-3.5 text-chart-2" />
                  )}
                </div>
                <div className="mt-3 font-display text-sm font-bold leading-snug">
                  {item.label}
                </div>
                <div className="mt-1 text-[11px] text-muted-foreground">
                  {item.detail}
                </div>
              </li>
            ))}
          </ol>

          {/* 7 Crates + 2-Col Roadmap/Contributing Tile = Exact 3x3 Full-Width Grid */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {WORKSPACE_CRATES.map((crate, idx) => (
              <Reveal key={crate.name} delayMs={idx * 45} className="h-full">
                <article className="flex h-full flex-col rounded-md border border-border bg-card p-5 transition-all duration-200 hover:border-foreground/45 hover:-translate-y-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <code className="inline-flex items-center gap-1.5 text-xs font-semibold text-foreground">
                      <Cpu className="size-3.5 text-signal" />
                      {crate.name}
                    </code>
                    <span className="text-[11px] text-muted-foreground">
                      {crate.role}
                    </span>
                  </div>
                  <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
                    {crate.details}
                  </p>
                  <div className="mt-auto pt-4">
                    <div className="rounded-sm border border-border bg-muted px-2.5 py-1.5 text-[11px] text-foreground/90">
                      {crate.constraint}
                    </div>
                  </div>
                </article>
              </Reveal>
            ))}

            <Reveal delayMs={320} className="h-full sm:col-span-2 lg:col-span-2">
              <article className="flex h-full flex-col justify-between rounded-md border border-border bg-card overflow-hidden transition-all duration-200 hover:border-foreground/45">
                <div
                  aria-hidden="true"
                  className="h-2 w-full border-b border-border arma-dither-strip arma-dither-strip-animated"
                />
                <div className="flex flex-1 flex-col justify-between p-5">
                  <div>
                    <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                      <FileCode2 className="size-4 text-signal" />
                      <span>23-Phase Open Roadmap (P00–P22) · Help Build arma</span>
                    </div>
                    <p className="mt-2.5 text-xs leading-relaxed text-muted-foreground">
                      Every phase in <code className="text-foreground">roadmap/P00.json</code>{" "}
                      through <code className="text-foreground">P22.json</code>{" "}
                      defines explicit prerequisites, task contracts, acceptance
                      criteria, and historical evidence. Inspect any task locally
                      with <code className="text-foreground">just task P09.08</code>{" "}
                      and open a pull request on GitHub.
                    </p>
                  </div>
                  <div className="mt-5 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                    <Button asChild variant="outline" size="sm" className="h-9 w-full">
                      <a
                        href={`${GITHUB_URL}/blob/main/IMPLEMENTATION_PLAN.md`}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        Implementation Plan
                        <ArrowUpRight className="size-3.5 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
                      </a>
                    </Button>
                    <Button asChild variant="default" size="sm" className="h-9 w-full">
                      <a
                        href={`${GITHUB_URL}/pulls`}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        <GitPullRequest className="size-3.5" />
                        Open a Pull Request
                      </a>
                    </Button>
                  </div>
                </div>
              </article>
            </Reveal>
          </div>
        </section>

        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <Separator variant="dither" />
        </div>

        {/* SECTION 4: STRUCTURED COMPARISON TABLE (Full max-w-6xl width, clean solid row hover) */}
        <section
          id="compare"
          aria-labelledby="compare-heading"
          className="mx-auto max-w-6xl px-4 py-16 sm:px-6 sm:py-20"
        >
          <Reveal>
            <div className="mb-8 grid gap-4 lg:grid-cols-12 lg:items-end">
              <div className="lg:col-span-7">
                <Badge variant="outline">04 // Architectural Comparison</Badge>
                <h2
                  id="compare-heading"
                  className="mt-3 font-display text-3xl font-bold tracking-[-0.03em] sm:text-4xl"
                >
                  Harness vs. wrapper CLIs.
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-muted-foreground lg:col-span-5 lg:text-right">
                Why a local-first Rust engineering harness differs fundamentally
                from single-vendor cloud agent wrappers.
              </p>
            </div>
          </Reveal>

          <Reveal delayMs={80}>
            <div className="overflow-x-auto rounded-md border border-border bg-card">
              <table className="w-full border-collapse text-left text-xs">
                <caption className="sr-only">
                  Architectural comparison between arma and conventional cloud or
                  single-vendor AI coding agent CLIs
                </caption>
                <thead>
                  <tr className="border-b border-border bg-muted text-[11px] uppercase tracking-[0.08em] text-muted-foreground">
                    <th scope="col" className="px-5 py-3.5 font-semibold w-[22%]">
                      Dimension
                    </th>
                    <th scope="col" className="px-5 py-3.5 font-semibold text-foreground w-[42%]">
                      arma (Local-First Rust Harness)
                    </th>
                    <th scope="col" className="px-5 py-3.5 font-semibold w-[36%]">
                      Conventional Agent CLIs
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {COMPARISON_ROWS.map((row) => (
                    <tr
                      key={row.dimension}
                      className="transition-colors duration-150 hover:bg-accent/55"
                    >
                      <th
                        scope="row"
                        className="px-5 py-4 align-top font-semibold text-foreground"
                      >
                        {row.dimension}
                      </th>
                      <td className="px-5 py-4 align-top leading-relaxed text-foreground">
                        {row.arma}
                      </td>
                      <td className="px-5 py-4 align-top leading-relaxed text-muted-foreground">
                        {row.typical}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Reveal>
        </section>

        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <Separator variant="dither" />
        </div>

        {/* SECTION 5: TECHNICAL FAQ — Full max-w-6xl width matching every other section */}
        <section
          id="faq"
          aria-labelledby="faq-heading"
          className="mx-auto max-w-6xl px-4 py-16 sm:px-6 sm:py-20"
        >
          <Reveal>
            <div className="mb-8 grid gap-4 lg:grid-cols-12 lg:items-end">
              <div className="lg:col-span-7">
                <Badge variant="outline">05 // Technical FAQ</Badge>
                <h2
                  id="faq-heading"
                  className="mt-3 font-display text-3xl font-bold tracking-[-0.03em] sm:text-4xl"
                >
                  Frequently asked questions.
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-muted-foreground lg:col-span-5 lg:text-right">
                Direct engineering answers on spend limits, OS sandboxing, offline
                commands, and open-source licensing.
              </p>
            </div>
          </Reveal>

          <Reveal delayMs={80}>
            <div className="rounded-md border border-border bg-card px-6 py-2">
              <Accordion
                type="multiple"
                defaultValue={["faq-0", "faq-1"]}
              >
                {FAQ_ITEMS.map((item, idx) => (
                  <AccordionItem
                    key={item.question}
                    value={`faq-${idx}`}
                    className={idx === FAQ_ITEMS.length - 1 ? "border-b-0" : undefined}
                  >
                    <AccordionTrigger>{item.question}</AccordionTrigger>
                    <AccordionContent>{item.answer}</AccordionContent>
                  </AccordionItem>
                ))}
              </Accordion>
            </div>
          </Reveal>
        </section>

        {/* SECTION 6: OPEN-SOURCE CTA BAND — Full max-w-6xl width, equal-width buttons, animated Bayer horizon */}
        <section
          aria-labelledby="cta-heading"
          className="mx-auto max-w-6xl px-4 pb-16 sm:px-6 sm:pb-20"
        >
          <Reveal>
            <div className="overflow-hidden rounded-md border border-border bg-card">
              {/* Dedicated Animated 1-Bit Bayer Horizon Art Header (zero text overlay) */}
              <div className="h-14 w-full border-b border-border bg-background">
                <DitherCanvas mode="horizon" pixelScale={3} />
              </div>

              <div className="grid w-full items-center gap-8 p-7 sm:p-10 lg:grid-cols-[minmax(0,1fr)_420px]">
                <div className="min-w-0 space-y-2.5">
                  <div className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.08em] text-signal">
                    <GitPullRequest className="size-3.5" />
                    <span>Open Source · GPL-3.0-only · Open to Contributions</span>
                  </div>
                  <h2
                    id="cta-heading"
                    className="font-display text-2xl font-extrabold tracking-[-0.03em] sm:text-3xl"
                  >
                    Audit the code. Contribute to the harness.
                  </h2>
                  <p className="text-xs leading-relaxed text-muted-foreground sm:text-sm">
                    arma is developed openly in Rust and welcomes contributors across
                    runtime confinement, provider adapters, route verification, and
                    TLA+ / Lean proofs. Clone the repo and run{" "}
                    <code className="text-foreground">just check</code> locally.
                  </p>
                </div>

                {/* Exact equal-width & equal-height buttons */}
                <div className="grid w-full grid-cols-1 gap-3 sm:grid-cols-2">
                  <QuickstartDialog
                    className="h-11 w-full"
                    label="Run Dry-Run"
                  />
                  <Button
                    asChild
                    variant="outline"
                    size="lg"
                    className="h-11 w-full"
                  >
                    <a
                      href={GITHUB_URL}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <span>Contribute</span>
                      <ArrowUpRight className="size-4 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
                    </a>
                  </Button>
                </div>
              </div>
            </div>
          </Reveal>
        </section>
      </main>

      {/* REDESIGNED ARCHITECTURAL FOOTER — Clean, proportional, zero clutter */}
      <footer
        role="contentinfo"
        className="border-t border-border bg-card"
      >
        <div aria-hidden="true" className="h-1 w-full arma-dither-dense" />

        <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
          <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
            <div className="flex items-center gap-3.5">
              <ArmaLogo className="size-9 text-foreground" variant="mono" decorative />
              <div>
                <div className="font-display text-lg font-extrabold leading-none tracking-[-0.03em] text-foreground">
                  arma
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Local-first Rust engineering harness for multi-model AI coding.
                </p>
              </div>
            </div>

            <nav
              aria-label="Footer navigation"
              className="flex flex-wrap items-center gap-6 text-xs text-muted-foreground"
            >
              <a
                href={GITHUB_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="transition-colors duration-150 hover:text-foreground"
              >
                GitHub
              </a>
              <a
                href={`${GITHUB_URL}/blob/main/docs/threat-model.md`}
                target="_blank"
                rel="noopener noreferrer"
                className="transition-colors duration-150 hover:text-foreground"
              >
                Threat Model
              </a>
              <a
                href={`${GITHUB_URL}/blob/main/IMPLEMENTATION_PLAN.md`}
                target="_blank"
                rel="noopener noreferrer"
                className="transition-colors duration-150 hover:text-foreground"
              >
                Roadmap
              </a>
              <a
                href={`${GITHUB_URL}/issues`}
                target="_blank"
                rel="noopener noreferrer"
                className="transition-colors duration-150 hover:text-foreground"
              >
                Contribute
              </a>
            </nav>
          </div>

          <div className="mt-8 flex flex-col gap-2 border-t border-border pt-6 text-[11px] text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
            <span>
              Open source under{" "}
              <a
                href={SITE_CONFIG.licenseUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-foreground underline-offset-4 hover:underline"
              >
                {SITE_CONFIG.license}
              </a>{" "}
              · Community contributions welcome.
            </span>
            <span>
              Safe Rust · MSRV {SITE_CONFIG.msrv} · Edition {SITE_CONFIG.edition}
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
