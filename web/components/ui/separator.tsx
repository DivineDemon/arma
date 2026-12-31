"use client";

import * as React from "react";
import * as SeparatorPrimitive from "@radix-ui/react-separator";
import { cn } from "@/lib/utils";

export function Separator({
  className,
  orientation = "horizontal",
  decorative = true,
  variant = "hairline",
  ...props
}: React.ComponentProps<typeof SeparatorPrimitive.Root> & {
  variant?: "hairline" | "dither";
}) {
  return (
    <SeparatorPrimitive.Root
      data-slot="separator"
      decorative={decorative}
      orientation={orientation}
      className={cn(
        "shrink-0",
        variant === "dither"
          ? orientation === "horizontal"
            ? "h-1.5 w-full arma-dither-dense"
            : "h-full w-1.5 arma-dither-dense"
          : orientation === "horizontal"
            ? "h-px w-full bg-border"
            : "h-full w-px bg-border",
        className
      )}
      {...props}
    />
  );
}
