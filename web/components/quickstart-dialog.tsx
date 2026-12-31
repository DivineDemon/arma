"use client";

import { ArrowUpRight, Terminal } from "lucide-react";
import { GITHUB_URL } from "@/lib/site";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { CopyCommand } from "@/components/copy-command";

interface QuickstartDialogProps {
  className?: string;
  label?: string;
}

export function QuickstartDialog({
  className,
  label = "Run Offline Dry-Run",
}: QuickstartDialogProps) {
  return (
    <Dialog>
      <DialogTrigger asChild>
        <Button variant="signal" size="lg" className={cn("h-11", className)}>
          <Terminal className="size-4" />
          <span>{label}</span>
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Verify arma locally in 60 seconds</DialogTitle>
          <DialogDescription>
            Requires rustup (Rust 1.89+), Git, and a C compiler on macOS or
            Linux. Neither command calls an external model or requires an API
            key.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3 pt-1">
          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-muted-foreground">
              01 · Clone repository
            </div>
            <CopyCommand wrap command={`git clone ${GITHUB_URL} && cd arma`} />
          </div>

          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-muted-foreground">
              02 · Simulate FreeOnly routing policy
            </div>
            <CopyCommand wrap command="cargo run -p arma-cli -- route dry-run tests/fixtures/route_sim/scenario.json" />
          </div>

          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-muted-foreground">
              03 · Inspect versioned model catalog
            </div>
            <CopyCommand wrap command="cargo run -p arma-cli -- catalog tests/fixtures/catalog-export/snapshot.json" />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4 text-xs text-muted-foreground">
          <span>
            Open source (GPL-3.0) — run{" "}
            <code className="text-foreground">just check</code> before opening a PR.
          </span>
          <Button asChild variant="outline" size="sm">
            <a href={GITHUB_URL} target="_blank" rel="noopener noreferrer">
              Open GitHub
              <ArrowUpRight className="size-3.5 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </a>
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
