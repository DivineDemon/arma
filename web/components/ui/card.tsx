import * as React from "react";
import { cn } from "@/lib/utils";

export function Card({
  className,
  ditherStrip = false,
  children,
  ...props
}: React.HTMLAttributes<HTMLDivElement> & { ditherStrip?: boolean }) {
  return (
    <div
      data-slot="card"
      className={cn(
        "group relative flex flex-col rounded-md border border-border bg-card text-card-foreground overflow-hidden transition-all duration-200 ease-out hover:border-foreground/45",
        className
      )}
      {...props}
    >
      {ditherStrip ? (
        <div
          aria-hidden="true"
          className="h-2 w-full border-b border-border arma-dither-strip shrink-0"
        />
      ) : null}
      {children}
    </div>
  );
}

export function CardHeader({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      data-slot="card-header"
      className={cn("flex flex-col gap-1.5 p-5", className)}
      {...props}
    />
  );
}

export function CardTitle({
  className,
  ...props
}: React.HTMLAttributes<HTMLHeadingElement>) {
  return (
    <h3
      data-slot="card-title"
      className={cn(
        "font-display text-lg font-bold leading-snug tracking-[-0.02em]",
        className
      )}
      {...props}
    />
  );
}

export function CardDescription({
  className,
  ...props
}: React.HTMLAttributes<HTMLParagraphElement>) {
  return (
    <p
      data-slot="card-description"
      className={cn("text-xs leading-relaxed text-muted-foreground", className)}
      {...props}
    />
  );
}

export function CardContent({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      data-slot="card-content"
      className={cn("px-5 pb-5 text-sm leading-relaxed", className)}
      {...props}
    />
  );
}
