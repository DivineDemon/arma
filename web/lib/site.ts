export const SITE_URL =
  process.env.NEXT_PUBLIC_SITE_URL?.replace(/\/$/, "") ||
  (process.env.VERCEL_PROJECT_PRODUCTION_URL
    ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`
    : "https://arma.mushoodhanif.com");

export const GITHUB_URL = "https://github.com/DivineDemon/arma";

export const SITE_CONFIG = {
  name: "arma",
  tagline: "Local-First Rust Engineering Harness for Multi-Model AI Coding",
  shortDescription:
    "arma is a standalone, local-first, CLI-first Rust harness for coordinating coding work across AI models with fail-closed spend limits, OS path confinement, and canonical SQLite audit logs.",
  longDescription:
    "Coordinate coding work across Codex, OpenCode, Antigravity, and OpenRouter on your own machine. Written in pure safe Rust (MSRV 1.89, unsafe_code forbidden) with default FreeOnly spend enforcement, openat2/O_NOFOLLOW_ANY filesystem confinement, SSRF-blocked egress, and content-addressed verification evidence.",
  license: "GPL-3.0-only",
  licenseUrl: `${GITHUB_URL}/blob/main/LICENSE`,
  msrv: "1.89.0",
  edition: "2024",
  repo: GITHUB_URL,
  author: "arma contributors",
  keywords: [
    "arma",
    "Rust AI coding harness",
    "local-first AI agent orchestrator",
    "multi-model coding CLI",
    "zero unapproved spend AI router",
    "fail-closed AI sandbox",
    "Codex OpenCode Antigravity OpenRouter router",
    "AI agent security harness",
    "openat2 sandbox coding agent",
    "deterministic AI model routing",
    "GPL-3.0 AI engineering tool",
    "SQLite WAL agent journal",
  ],
} as const;

export interface SecurityInvariant {
  id: string;
  code: string;
  title: string;
  summary: string;
  mechanism: string;
  boundary: string;
}

export const SECURITY_INVARIANTS: SecurityInvariant[] = [
  {
    id: "zero-spend",
    code: "INV-01",
    title: "Zero Unapproved Spend",
    summary:
      "Default SpendLimit::FreeOnly. arma never infers free pricing from model names, missing provenance, or unverified flags.",
    mechanism:
      "Rejects duplicate price units, stale snapshots, and unknown payable rates. Enforces atomic per-task, per-day, and per-month reservations against actual request envelopes.",
    boundary: "Billing & Quota Ledger",
  },
  {
    id: "os-confinement",
    code: "INV-02",
    title: "Fail-Closed OS & Path Confinement",
    summary:
      "Silent fallback to unsandboxed host execution is forbidden. Every read and write is confined inside assigned worktree roots.",
    mechanism:
      "Uses Linux openat2 (RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS, STATX_MNT_ID) and macOS O_NOFOLLOW_ANY, rejects hardlink escapes (st_nlink == 1), and applies Unicode NFC case-folding to excluded paths.",
    boundary: "Kernel & Filesystem",
  },
  {
    id: "egress-secrets",
    code: "INV-03",
    title: "Egress & Credential Hygiene",
    summary:
      "Credentials are scoped to the specific adapter and never enter prompts, model-visible files, tool arguments, or audit logs.",
    mechanism:
      "Blocks SSRF to loopback, link-local, RFC 1918, CGNAT (100.64.0.0/10), and IPv6 ULA/NAT64. Zeroizes secret buffers on drop and writes secret files atomically at 0o600/0o700.",
    boundary: "Network & Keyring Broker",
  },
  {
    id: "canonical-durability",
    code: "INV-04",
    title: "Canonical Durability & Crash Safety",
    summary:
      "The harness—never a provider thread or lossy summary—owns task lineage, the event journal, and content-addressed evidence.",
    mechanism:
      "SQLite WAL with a serialized writer and FTS5 lexical search. Process groups receive SIGKILL before leader reaping to prevent PID/PGID reuse; sandbox guards live until termination completes.",
    boundary: "Journal & Process Supervisor",
  },
  {
    id: "independent-verification",
    code: "INV-05",
    title: "Independent Verification, Zero Shortcuts",
    summary:
      "A model claiming success never completes a task. Acceptance criteria, proofs, and security gauntlets run independently against the final revision.",
    mechanism:
      "Agents cannot self-grant permissions, tools, or spend. Workspace enforces unsafe_code = forbid, clippy -D warnings, cargo-deny license audits, and TLA+ / Lean 4 formal specifications.",
    boundary: "Verification & Governance",
  },
];

export interface CrateModule {
  name: string;
  role: string;
  details: string;
  constraint: string;
}

export const WORKSPACE_CRATES: CrateModule[] = [
  {
    name: "arma-domain",
    role: "Pure Domain Contracts",
    details:
      "Typed IDs, spend limits, routing policy rules, task state machines, grants, and canonical evidence records.",
    constraint: "Zero workspace path deps · Zero I/O crates",
  },
  {
    name: "arma-store",
    role: "Durable SQLite WAL & FTS5",
    details:
      "Append-only event journal, transactional projections, catalog snapshots, migrations, backups, and verifiable restores.",
    constraint: "Single serialized writer · Crash-safe replay",
  },
  {
    name: "arma-runtime",
    role: "Sandbox & Process Supervision",
    details:
      "Path confinement, isolated Git worktrees, OS sandboxing, credential brokerage, and process-group lifecycle management.",
    constraint: "Fail-closed · No host fallback",
  },
  {
    name: "arma-providers",
    role: "Multi-Provider Adapters",
    details:
      "Feature-flagged integrations for Codex, OpenCode, Antigravity, and OpenRouter with account-aware capability tracking.",
    constraint: "Off by default · rustls only (no OpenSSL)",
  },
  {
    name: "arma-intelligence",
    role: "Context & Project Memory",
    details:
      "Lossless handoff synthesis, project intelligence export (ARMA_PROJECT.md, AGENTS.md, skills), and bounded retrieval.",
    constraint: "Provenance-tracked · No summary-only history",
  },
  {
    name: "arma-engine",
    role: "Orchestration & Routing Engine",
    details:
      "Deterministic model/effort router, quota reservation & settlement, loop/graph/team/council coordination, and verification gates.",
    constraint: "Library-tested · Independent acceptance checks",
  },
  {
    name: "arma-cli",
    role: "Single Standalone Binary",
    details:
      "Offline dry-run route simulation, catalog inspection, backup/verify/restore, audit playback, and project export.",
    constraint: "Pre-Tokio Linux namespace helper intercept",
  },
];

export interface CliScenario {
  id: string;
  label: string;
  status: "Working Offline" | "State & Audit" | "Project Memory";
  command: string;
  description: string;
  output: string;
}

export const CLI_SCENARIOS: CliScenario[] = [
  {
    id: "route-dry-run",
    label: "route dry-run",
    status: "Working Offline",
    command: "cargo run -p arma-cli -- route dry-run tests/fixtures/route_sim/scenario.json",
    description:
      "Simulates deterministic model selection under real spend caps and risk capability floors—without API keys or network calls.",
    output: `$ arma route dry-run tests/fixtures/route_sim/scenario.json
Route dry-run: offline-route-sim
Policy: route-policy/v1
Objective: cost_efficient_among_feasible

[base] remaining_spend_pico_usd=1000000
  pool: free-capable, paid-stronger, weak-free
  selected: free-capable
  route: fixture/00000000-0000-4000-8000-0000000000a1/free-capable-model
  preference: free_first
  logical_effort: low · estimate_ms: 2000 (measured_latency)
  reasons:
    - rejected weak-free: risk capability low below floor elevated
    - free-first selected free-capable meeting floor elevated

[quota-tight] remaining_spend_pico_usd=500
  pool: paid-stronger, weak-free
  selected: (none)
  rejections:
    - paid-stronger @ eligibility: paid: cost 1000 exceeds remaining 500
    - weak-free @ preference: rejected weak-free: risk capability low below floor elevated`,
  },
  {
    id: "catalog",
    label: "catalog",
    status: "Working Offline",
    command: "cargo run -p arma-cli -- catalog tests/fixtures/catalog-export/snapshot.json",
    description:
      "Inspects versioned model snapshots, verified pricing units, and observation staleness. Unknown prices stay explicitly unknown—never coerced to zero.",
    output: `$ arma catalog tests/fixtures/catalog-export/snapshot.json
Catalog snapshot: verified_checksum · provenance: fixture-export
Policy invariant: unknown_price != free · stale_prices_rejected

MODEL                  PROVENANCE   PRICE_STATE      AGE       RISK_TIER
free-capable-model     verified     free_explicit    120s      elevated
paid-stronger-model    verified     1000 pico_usd    120s      high
unpriced-candidate     unverified   unknown (BLOCKED) 940s     standard`,
  },
  {
    id: "audit-backup",
    label: "backup & audit",
    status: "State & Audit",
    command: "arma backup --out ./state.bak && arma verify ./state.bak && arma audit",
    description:
      "Protects canonical SQLite WAL state with verifiable backups, dry-run migrations, and tamper-evident handoff/evidence playback.",
    output: `$ arma verify ./state.bak
integrity_check: ok
journal_mode: wal · schema_version: current
content_addressed_artifacts: verified
pending_reservations: 0 · unapproved_spend_pico_usd: 0`,
  },
  {
    id: "project-export",
    label: "project export",
    status: "Project Memory",
    command: "arma project export",
    description:
      "Exports durable project intelligence into ARMA_PROJECT.md, AGENTS.md, and scoped skill files while preserving user-edited files.",
    output: `$ arma project export
exported: ARMA_PROJECT.md (canonical project memory)
exported: AGENTS.md (workspace directives · user edits preserved)
exported: skill bindings (provenance pinned)
inspect:  arma team inspect | arma context inspect`,
  },
];

export interface ComparisonRow {
  dimension: string;
  arma: string;
  typical: string;
}

export const COMPARISON_ROWS: ComparisonRow[] = [
  {
    dimension: "Default Spend Policy",
    arma: "SpendLimit::FreeOnly by default; fail-closed on unknown/stale pricing; atomic pico-USD reservation.",
    typical: "Direct billed API calls or implicit paid fallback when rate-limited.",
  },
  {
    dimension: "Execution & State Ownership",
    arma: "Harness owns task lineage, SQLite WAL event journal, and content-addressed evidence locally.",
    typical: "Locked inside vendor cloud threads or ephemeral terminal scrollback.",
  },
  {
    dimension: "Filesystem & OS Sandbox",
    arma: "Fail-closed Linux openat2 / macOS O_NOFOLLOW_ANY confinement; hardlink rejection; no silent host fallback.",
    typical: "Best-effort path string checks or unrestricted host shell execution.",
  },
  {
    dimension: "Multi-Model Coordination",
    arma: "Provider-agnostic routing across Codex, OpenCode, Antigravity, and OpenRouter with explicit policy rules.",
    typical: "Single-vendor lock-in or manual copy-paste between separate CLIs.",
  },
  {
    dimension: "Verification & Completion",
    arma: "Independent acceptance criteria and proof gates; model finish claims never mark work done.",
    typical: "Agent self-reports task completion without independent evidence checks.",
  },
  {
    dimension: "Implementation & License",
    arma: "Pure safe Rust (MSRV 1.89, unsafe_code = forbid, rustls), GPL-3.0-only open source.",
    typical: "Proprietary closed binaries or Node/Python wrappers with broad runtime dependencies.",
  },
];

export interface FaqItem {
  question: string;
  answer: string;
}

export const FAQ_ITEMS: FaqItem[] = [
  {
    question: "What is arma?",
    answer:
      "arma is a standalone, local-first, CLI-first engineering harness written in safe Rust (MSRV 1.89, Edition 2024) for coordinating coding work across multiple AI models on your own machine. Instead of trusting a single cloud agent thread, arma owns task state, routing policies, quota budgets, OS sandboxing, and independent verification locally.",
  },
  {
    question: "How does arma guarantee zero unapproved API spend?",
    answer:
      "arma defaults to SpendLimit::FreeOnly and fails closed whenever pricing, entitlement, or remaining budget is missing or stale. It never infers free pricing from model names or unverified booleans, rejects duplicate price units, and requires atomic reservations against actual request token envelopes before any payable dispatch.",
  },
  {
    question: "Can I run arma today without an API key?",
    answer:
      "Yes. You can clone the repository and run offline commands right now using Rust 1.89+, Git, and a C compiler on macOS or Linux—including `arma route dry-run`, `arma catalog`, `arma backup`, `arma verify`, `arma restore`, `arma migrate --dry-run`, `arma audit`, `arma project export`, `arma team inspect`, and `arma context inspect`. No model call or API key is required for these workflows.",
  },
  {
    question: "Is arma finished for end-to-end autonomous coding tasks yet?",
    answer:
      "No—arma is actively in development and documents its current boundaries transparently. Today, the core seven-crate architecture, deterministic route simulation, catalog inspection, durable state tools, and engine library tests work locally, while end-to-end CLI task execution and live provider adapters (Codex, OpenCode, Antigravity, OpenRouter) remain behind opt-in feature flags and active roadmap gates.",
  },
  {
    question: "How is arma different from single-vendor coding CLIs like Claude Code or Codex CLI?",
    answer:
      "Single-vendor CLIs tie task history, routing, and permissions to one provider's loop. arma sits above providers as a local-first Rust harness: it routes work units across multiple models and native adapters based on explicit cost and risk policies, isolates writes in scoped worktrees with OS-level confinement, preserves canonical history in SQLite WAL, and verifies outcomes independently.",
  },
  {
    question: "What OS and filesystem security boundaries does arma enforce?",
    answer:
      "arma forbids silent fallback to unsandboxed host execution. It enforces path confinement using Linux openat2 (RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS, STATX_MNT_ID) and macOS O_NOFOLLOW_ANY, blocks hardlink escapes (st_nlink == 1), applies Unicode NFC case-folding to exclusion checks, blocks SSRF to private/loopback/CGNAT/ULA ranges, zeroizes secret buffers on drop, and kills entire process groups before reaping child leaders.",
  },
  {
    question: "Does arma require a cloud account or send my codebase to an arma server?",
    answer:
      "No. arma is strictly local-first with zero compulsory cloud infrastructure, zero telemetry backend, and zero SaaS lock-in. Task state, event journals, FTS5 search indexes, and content-addressed evidence stay on your own disk under your control.",
  },
  {
    question: "What license does arma use, and is it open to contributions?",
    answer:
      "arma is 100% open source under the GPL-3.0-only license and actively welcomes community contributions—including bug reports, security audits, provider adapters, documentation, and formal TLA+/Lean proofs. The Rust workspace targets MSRV 1.89.0 (Edition 2024) with locked dependencies, workspace-wide unsafe_code = forbid, rustls instead of OpenSSL, and automated cargo-deny checks.",
  },
];
