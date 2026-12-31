"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";

interface CopyCommandProps {
  command: string;
  className?: string;
  /** Wrap a long command onto several lines instead of scrolling it sideways. */
  wrap?: boolean;
}

export function CopyCommand({
  command,
  className,
  wrap = false,
}: CopyCommandProps) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div
      className={cn(
        "flex w-full min-w-0 items-center justify-between gap-3 rounded-md border border-border bg-card px-3.5 py-2.5 text-xs",
        className
      )}
    >
      <code
        className={cn(
          "min-w-0 flex-1 text-foreground",
          wrap ? "break-words whitespace-pre-wrap" : "overflow-x-auto whitespace-nowrap"
        )}
      >
        <span className="mr-2 select-none text-signal">$</span>
        {command}
      </code>
      <button
        type="button"
        onClick={handleCopy}
        aria-label={`Copy command: ${command}`}
        className="inline-flex shrink-0 items-center gap-1.5 rounded-sm border border-border bg-secondary px-2 py-1 text-[11px] font-medium text-secondary-foreground transition-colors hover:bg-accent cursor-pointer"
      >
        {copied ? (
          <>
            <Check className="size-3.5 text-chart-2" />
            <span>Copied</span>
          </>
        ) : (
          <>
            <Copy className="size-3.5" />
            <span>Copy</span>
          </>
        )}
      </button>
    </div>
  );
}
