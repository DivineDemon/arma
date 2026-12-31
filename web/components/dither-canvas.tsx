"use client";

import { useEffect, useRef } from "react";
import { cn } from "@/lib/utils";

type DitherMode = "reticle" | "terrain" | "pipeline" | "horizon";

interface DitherCanvasProps {
  mode: DitherMode;
  className?: string;
  pixelScale?: number;
}

// Canonical 4x4 ordered Bayer threshold matrix normalized to [0..1]
const BAYER_4 = [
  0 / 16, 8 / 16, 2 / 16, 10 / 16,
  12 / 16, 4 / 16, 14 / 16, 6 / 16,
  3 / 16, 11 / 16, 1 / 16, 9 / 16,
  15 / 16, 7 / 16, 13 / 16, 5 / 16,
];

function getPalette(isDark: boolean) {
  if (isDark) {
    return {
      bg: [14, 13, 12] as const,        // #0E0D0C Obsidian
      fg: [239, 236, 228] as const,     // #EFECE4 Tungsten Bone
      sig: [229, 72, 59] as const,      // #E5483B Reticle Vermilion
      muted: [48, 45, 41] as const,     // Subtle gunmetal pixel
    };
  }
  return {
    bg: [243, 239, 230] as const,       // #F3EFE6 Drafting Paper
    fg: [18, 17, 16] as const,          // #121110 Carbon Ink
    sig: [196, 41, 30] as const,        // #C4291E Print Vermilion
    muted: [204, 196, 184] as const,    // Subtle drafting rule pixel
  };
}

export function DitherCanvas({
  mode,
  className,
  pixelScale = 3,
}: DitherCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) return;

    const prefersReduced = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    let rafId = 0;
    let visible = true;
    let width = 0;
    let height = 0;
    let imgData: ImageData | null = null;
    let startTime = performance.now();

    function resize() {
      if (!canvas || !ctx) return;
      const rect = canvas.getBoundingClientRect();
      const nextW = Math.max(32, Math.floor(rect.width / pixelScale));
      const nextH = Math.max(12, Math.floor(rect.height / pixelScale));
      if (nextW !== width || nextH !== height) {
        width = nextW;
        height = nextH;
        canvas.width = width;
        canvas.height = height;
        imgData = ctx.createImageData(width, height);
      }
    }

    function renderFrame(now: number) {
      if (!ctx || !imgData || width === 0 || height === 0) return;
      const isDark = document.documentElement.classList.contains("dark");
      const pal = getPalette(isDark);
      const t = prefersReduced ? 1.2 : (now - startTime) * 0.001;
      const buf = imgData.data;

      for (let y = 0; y < height; y++) {
        const ny = y / height;
        const by = (y & 3) << 2;
        for (let x = 0; x < width; x++) {
          const nx = x / width;
          const bayer = BAYER_4[by + (x & 3)];

          let lum = 0;
          let isSignal = false;

          if (mode === "reticle") {
            const dx = (nx - 0.5) * (width / height);
            const dy = ny - 0.5;
            const r = Math.sqrt(dx * dx + dy * dy);
            const ang = Math.atan2(dy, dx);
            // Expanding subtle rangefinder ripples + slow sweeping radar arc
            const ringWave = Math.sin(r * 22.0 - t * 1.45) * 0.5 + 0.5;
            const sweepDiff = ((ang - t * 0.55) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2);
            const sweep = Math.max(0, 1 - sweepDiff / 1.1) * 0.48;
            // Fade out cleanly near center so the crisp logo breathes cleanly
            const outerFade = Math.min(1, Math.max(0, (r - 0.24) * 3.4));
            const edgeFade = Math.min(1, Math.max(0, (0.76 - r) * 2.5));
            lum = (ringWave * 0.22 + sweep * 0.55) * outerFade * edgeFade;
            if (sweepDiff < 0.055 && r > 0.28 && r < 0.66) {
              isSignal = true;
              lum = 0.85;
            }
          } else if (mode === "terrain") {
            // Animated 1-bit topographic oscilloscope ridges
            const ridge1 = Math.sin(nx * 10.5 + t * 0.9) * 0.22 + 0.52;
            const ridge2 = Math.cos(nx * 21.0 - t * 1.35 + Math.sin(nx * 5)) * 0.14 + 0.54;
            const dist1 = Math.abs(ny - ridge1);
            const dist2 = Math.abs(ny - ridge2);
            const fill = ny > ridge1 ? (ny - ridge1) * 1.55 : 0;
            const crest = Math.max(0, 1 - dist1 * 9.0) * 0.72;
            const echo = Math.max(0, 1 - dist2 * 11.0) * 0.4;
            lum = Math.min(0.95, fill * 0.55 + crest + echo);
            if (dist1 < 0.05 && Math.sin(nx * 18 - t * 2.2) > 0.72) {
              isSignal = true;
            }
          } else if (mode === "pipeline") {
            // Crisp horizontal telemetry pulses marching through 5 routing gates
            const lane = Math.abs(ny - 0.5);
            const track = lane < 0.24 ? (0.24 - lane) * 1.4 : 0;
            const pulse1 = Math.exp(-Math.pow(((nx - ((t * 0.22) % 1.2) + 0.1)), 2) * 140);
            const pulse2 = Math.exp(-Math.pow(((nx - (((t * 0.22) + 0.55) % 1.2) + 0.1)), 2) * 180);
            const gateTicks = Math.abs(((nx * 5) % 1) - 0.5) > 0.46 ? 0.55 : 0;
            lum = Math.min(0.96, track * 0.42 + (pulse1 + pulse2) * 0.78 + gateTicks * 0.45);
            if (pulse1 > 0.52 && lane < 0.2) {
              isSignal = true;
            }
          } else {
            // horizon: layered geometric Bayer horizon wave
            const wave =
              0.55 +
              Math.sin(nx * 7.0 + t * 0.7) * 0.18 +
              Math.cos(nx * 15.0 - t * 1.1) * 0.08;
            const depth = ny > wave ? (ny - wave) * 2.4 : Math.max(0, 0.22 - (wave - ny) * 0.9);
            const scanX = ((t * 0.16) % 1.15) - 0.075;
            const scanBeam = Math.exp(-Math.pow(nx - scanX, 2) * 260) * 0.65;
            lum = Math.min(0.95, depth + scanBeam * 0.45);
            if (scanBeam > 0.42 && Math.abs(ny - wave) < 0.14) {
              isSignal = true;
            }
          }

          const idx = (y * width + x) * 4;
          const on = lum > bayer;
          if (on) {
            const c = isSignal ? pal.sig : lum > 0.58 ? pal.fg : pal.muted;
            buf[idx] = c[0];
            buf[idx + 1] = c[1];
            buf[idx + 2] = c[2];
          } else {
            buf[idx] = pal.bg[0];
            buf[idx + 1] = pal.bg[1];
            buf[idx + 2] = pal.bg[2];
          }
          buf[idx + 3] = 255;
        }
      }

      ctx.putImageData(imgData, 0, 0);
    }

    resize();
    const ro = new ResizeObserver(() => {
      resize();
      renderFrame(performance.now());
    });
    ro.observe(canvas);

    const io = new IntersectionObserver(
      (entries) => {
        visible = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0.01 }
    );
    io.observe(canvas);

    // Re-render immediately when user toggles dark/light mode
    const mo = new MutationObserver(() => {
      renderFrame(performance.now());
    });
    mo.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class"],
    });

    let lastTick = 0;
    const step = (now: number) => {
      // Crisp 20fps stepped retro-instrument cadence (super lightweight CPU)
      if (visible && now - lastTick >= 50) {
        lastTick = now;
        renderFrame(now);
      }
      if (!prefersReduced) {
        rafId = requestAnimationFrame(step);
      }
    };

    renderFrame(performance.now());
    if (!prefersReduced) {
      rafId = requestAnimationFrame(step);
    }

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
      io.disconnect();
      mo.disconnect();
    };
  }, [mode, pixelScale]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className={cn("block h-full w-full", className)}
      style={{ imageRendering: "pixelated" }}
    />
  );
}
