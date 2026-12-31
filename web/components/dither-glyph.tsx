import { useId } from "react";
import { cn } from "@/lib/utils";

export type DitherGlyphKind =
  | "zero-spend"
  | "os-confinement"
  | "egress-secrets"
  | "canonical-durability"
  | "independent-verification"
  | "open-source";

interface DitherGlyphProps {
  kind: DitherGlyphKind;
  className?: string;
}

/**
 * Handcrafted 1-bit ordered Bayer SVG pixel illustrations for each invariant.
 * Crisp integer grid, zero blur, subtle hover transitions.
 */
export function DitherGlyph({ kind, className }: DitherGlyphProps) {
  const uid = useId().replace(/:/g, "");
  const pat = `dg-bayer-${uid}`;
  const patSig = `dg-bayer-sig-${uid}`;

  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      shapeRendering="crispEdges"
      className={cn(
        "size-12 shrink-0 text-foreground transition-transform duration-300 ease-out group-hover:scale-105",
        className
      )}
    >
      <defs>
        <pattern id={pat} width="4" height="4" patternUnits="userSpaceOnUse">
          <rect x="2" y="0" width="2" height="2" fill="currentColor" />
          <rect x="0" y="2" width="2" height="2" fill="currentColor" />
        </pattern>
        <pattern id={patSig} width="4" height="4" patternUnits="userSpaceOnUse">
          <rect x="2" y="0" width="2" height="2" fill="var(--signal)" />
          <rect x="0" y="2" width="2" height="2" fill="var(--signal)" />
        </pattern>
      </defs>

      {kind === "zero-spend" && (
        <>
          {/* Armored zero-spend vault lock */}
          <rect x="8" y="8" width="48" height="48" fill={`url(#${pat})`} opacity="0.45" />
          <rect x="14" y="26" width="36" height="26" fill="var(--background)" stroke="currentColor" strokeWidth="2" />
          <path d="M22 26V18C22 13 26 10 32 10C38 10 42 13 42 18V26" stroke="currentColor" strokeWidth="4" />
          <rect x="16" y="42" width="32" height="8" fill={`url(#${patSig})`} />
          <rect x="29" y="32" width="6" height="8" fill="var(--signal)" />
        </>
      )}

      {kind === "os-confinement" && (
        <>
          {/* Nested fail-closed root jail reticle */}
          <rect x="6" y="6" width="52" height="52" stroke={`url(#${pat})`} strokeWidth="6" />
          <rect x="18" y="18" width="28" height="28" fill="var(--background)" stroke="currentColor" strokeWidth="2" />
          <rect x="26" y="26" width="12" height="12" fill="currentColor" />
          <rect x="30" y="4" width="4" height="10" fill="var(--signal)" />
          <rect x="30" y="50" width="4" height="10" fill="var(--signal)" />
          <rect x="4" y="30" width="10" height="4" fill="var(--signal)" />
          <rect x="50" y="30" width="10" height="4" fill="var(--signal)" />
        </>
      )}

      {kind === "egress-secrets" && (
        <>
          {/* Shield + redacted credential key bar */}
          <polygon points="32,6 54,14 54,34 32,58 10,34 10,14" fill={`url(#${pat})`} />
          <polygon points="32,12 48,18 48,32 32,50 16,32 16,18" fill="var(--background)" stroke="currentColor" strokeWidth="2" />
          <rect x="22" y="26" width="20" height="4" fill="currentColor" />
          <rect x="22" y="33" width="12" height="4" fill="var(--signal)" />
          <rect x="36" y="33" width="6" height="4" fill={`url(#${patSig})`} />
        </>
      )}

      {kind === "canonical-durability" && (
        <>
          {/* Append-only SQLite WAL magnetic tape ledger */}
          <rect x="8" y="10" width="48" height="44" fill="var(--background)" stroke="currentColor" strokeWidth="2" />
          <rect x="10" y="12" width="44" height="10" fill={`url(#${pat})`} />
          <rect x="14" y="28" width="16" height="16" fill={`url(#${pat})`} stroke="currentColor" strokeWidth="2" />
          <rect x="34" y="28" width="16" height="16" fill={`url(#${pat})`} stroke="currentColor" strokeWidth="2" />
          <rect x="20" y="34" width="4" height="4" fill="var(--signal)" />
          <rect x="40" y="34" width="4" height="4" fill="currentColor" />
          <rect x="14" y="48" width="36" height="2" fill="currentColor" />
        </>
      )}

      {kind === "independent-verification" && (
        <>
          {/* Formal verification proof diamond + checkmark */}
          <polygon points="32,4 60,32 32,60 4,32" fill={`url(#${pat})`} />
          <polygon points="32,12 52,32 32,52 12,32" fill="var(--background)" stroke="currentColor" strokeWidth="2" />
          <path d="M23 32L29 38L42 25" stroke="var(--signal)" strokeWidth="4" strokeLinecap="square" />
        </>
      )}

      {kind === "open-source" && (
        <>
          {/* Open-source branching commit graph in 1-bit dither */}
          <rect x="6" y="6" width="52" height="52" fill={`url(#${pat})`} opacity="0.38" />
          <rect x="18" y="14" width="4" height="36" fill="currentColor" />
          <path d="M22 36H38C42 36 44 34 44 30V22" stroke="currentColor" strokeWidth="4" />
          <rect x="14" y="10" width="12" height="12" fill="var(--background)" stroke="currentColor" strokeWidth="2" />
          <rect x="18" y="14" width="4" height="4" fill="var(--signal)" />
          <rect x="38" y="14" width="12" height="12" fill="var(--background)" stroke="var(--signal)" strokeWidth="2" />
          <rect x="42" y="18" width="4" height="4" fill="var(--signal)" />
          <rect x="14" y="42" width="12" height="12" fill="var(--background)" stroke="currentColor" strokeWidth="2" />
          <rect x="18" y="46" width="4" height="4" fill="currentColor" />
        </>
      )}
    </svg>
  );
}
