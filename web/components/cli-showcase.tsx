"use client";

import { Terminal } from "lucide-react";
import { CLI_SCENARIOS } from "@/lib/site";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { CopyCommand } from "@/components/copy-command";

function renderTerminalLine(line: string, index: number) {
  if (line.startsWith("$ ")) {
    return (
      <div key={index} className="text-foreground font-medium">
        <span className="text-signal">$ </span>
        {line.slice(2)}
      </div>
    );
  }
  if (line.trim().startsWith("[base]") || line.trim().startsWith("[quota-tight]")) {
    return (
      <div key={index} className="text-chart-3 font-medium">
        {line}
      </div>
    );
  }
  if (
    line.includes("selected:") ||
    line.includes("integrity_check: ok") ||
    line.includes("verified")
  ) {
    return (
      <div key={index} className="text-chart-2">
        {line}
      </div>
    );
  }
  if (
    line.includes("rejected ") ||
    line.includes("exceeds remaining") ||
    line.includes("BLOCKED")
  ) {
    return (
      <div key={index} className="text-signal">
        {line}
      </div>
    );
  }
  if (line.startsWith("MODEL") || line.startsWith("Route dry-run:")) {
    return (
      <div key={index} className="text-foreground font-semibold">
        {line}
      </div>
    );
  }
  return (
    <div key={index} className="text-muted-foreground">
      {line || "\u00A0"}
    </div>
  );
}

export function CliShowcase() {
  return (
    <Tabs defaultValue={CLI_SCENARIOS[0].id} className="w-full">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <TabsList aria-label="arma CLI command examples">
          {CLI_SCENARIOS.map((scenario) => (
            <TabsTrigger key={scenario.id} value={scenario.id}>
              {scenario.label}
            </TabsTrigger>
          ))}
        </TabsList>
        <Badge variant="ok" className="w-fit">Zero API Keys Required</Badge>
      </div>

      {CLI_SCENARIOS.map((scenario) => (
        <TabsContent key={scenario.id} value={scenario.id} className="space-y-3">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-xs leading-relaxed text-muted-foreground">
              {scenario.description}
            </p>
            <Badge variant="outline" className="w-fit shrink-0">
              {scenario.status}
            </Badge>
          </div>

          <CopyCommand command={scenario.command} />

          <div className="rounded-md border border-border bg-card overflow-hidden">
            <div
              aria-hidden="true"
              className="h-1.5 w-full arma-dither-strip arma-dither-strip-animated border-b border-border"
            />
            <div className="flex items-center justify-between border-b border-border bg-muted px-4 py-2 text-[11px] uppercase tracking-[0.08em] text-muted-foreground">
              <span className="inline-flex items-center gap-2">
                <Terminal className="size-3.5 text-signal" />
                arma-cli · offline deterministic output
              </span>
              <span>rust 1.89 · locked</span>
            </div>
            <pre className="overflow-x-auto p-4 text-xs leading-6 sm:p-5">
              <code>
                {scenario.output
                  .split("\n")
                  .map((line, idx) => renderTerminalLine(line, idx))}
              </code>
            </pre>
          </div>
        </TabsContent>
      ))}
    </Tabs>
  );
}
