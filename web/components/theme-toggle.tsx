"use client";

import { useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";

export function ThemeToggle() {
  const [isDark, setIsDark] = useState(true);

  useEffect(() => {
    setIsDark(document.documentElement.classList.contains("dark"));
  }, []);

  function toggleTheme() {
    const next = !isDark;
    setIsDark(next);
    document.documentElement.classList.toggle("dark", next);
  }

  return (
    <Button
      type="button"
      variant="outline"
      size="icon"
      onClick={toggleTheme}
      aria-label={
        isDark
          ? "Switch to Drafting Paper light theme"
          : "Switch to Obsidian dark theme"
      }
      title={
        isDark
          ? "Switch to Light Mode (Drafting Paper)"
          : "Switch to Dark Mode (Obsidian)"
      }
    >
      {isDark ? (
        <Sun className="size-4 transition-transform duration-300 group-hover:rotate-45" />
      ) : (
        <Moon className="size-4 transition-transform duration-300 group-hover:-rotate-12" />
      )}
    </Button>
  );
}
