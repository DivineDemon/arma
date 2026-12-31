import { useId } from "react";
import { cn } from "@/lib/utils";

interface ArmaLogoProps {
  className?: string;
  variant?: "mono" | "signal";
  decorative?: boolean;
}

export function ArmaLogo({
  className,
  variant = "mono",
  decorative = false,
}: ArmaLogoProps) {
  const uid = useId().replace(/:/g, "");
  const reticlePat = `arma-reticle-${uid}`;
  const botPat = `arma-bot-${uid}`;
  const ringMask = `arma-ring-mask-${uid}`;
  const faceMask = `arma-face-mask-${uid}`;
  const botClip = `arma-bot-clip-${uid}`;

  const reticleFill =
    variant === "signal" ? "var(--signal)" : "currentColor";

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 1024 1024"
      fill="none"
      role={decorative ? undefined : "img"}
      aria-hidden={decorative ? true : undefined}
      aria-label={decorative ? undefined : "arma logo: dithered bot inside a canted targeting reticle"}
      className={cn("shrink-0", className)}
    >
      <defs>
        <pattern
          id={reticlePat}
          width="12"
          height="12"
          patternUnits="userSpaceOnUse"
        >
          <rect
            x="6"
            y="0"
            width="6"
            height="6"
            fill={reticleFill}
            shapeRendering="crispEdges"
          />
          <rect
            x="0"
            y="6"
            width="6"
            height="6"
            fill={reticleFill}
            shapeRendering="crispEdges"
          />
        </pattern>
        <pattern
          id={botPat}
          width="12"
          height="12"
          patternUnits="userSpaceOnUse"
        >
          <rect
            x="6"
            y="0"
            width="6"
            height="6"
            fill="currentColor"
            shapeRendering="crispEdges"
          />
          <rect
            x="0"
            y="6"
            width="6"
            height="6"
            fill="currentColor"
            shapeRendering="crispEdges"
          />
        </pattern>
        <mask id={ringMask}>
          <rect width="1024" height="1024" fill="white" />
          <g transform="rotate(-12 512 512)" fill="black">
            <rect x="476" y="114" width="72" height="190" />
            <rect x="476" y="720" width="72" height="190" />
            <rect x="114" y="476" width="190" height="72" />
            <rect x="720" y="476" width="190" height="72" />
          </g>
        </mask>
        <mask id={faceMask}>
          <polygon
            points="396,364 628,364 682,418 682,624 628,678 396,678 342,624 342,418"
            fill="white"
          />
          <polygon
            points="682,418 682,624 628,678 396,678 426,648 624,648 652,620 652,448"
            fill="black"
          />
          <rect x="376" y="450" width="272" height="100" rx="18" fill="black" />
        </mask>
        <clipPath id={botClip}>
          <polygon points="396,364 628,364 682,418 682,624 628,678 396,678 342,624 342,418" />
        </clipPath>
      </defs>

      <circle
        cx="512"
        cy="512"
        r="293"
        stroke={`url(#${reticlePat})`}
        strokeWidth="70"
        mask={`url(#${ringMask})`}
      />
      <g transform="rotate(-12 512 512)" fill={reticleFill}>
        <rect x="492" y="130" width="40" height="158" />
        <rect x="492" y="736" width="40" height="158" />
        <rect x="130" y="492" width="158" height="40" />
        <rect x="736" y="492" width="158" height="40" />
      </g>

      <rect x="498" y="310" width="28" height="58" rx="6" fill="currentColor" />
      <rect
        width="1024"
        height="1024"
        fill="currentColor"
        mask={`url(#${faceMask})`}
      />
      <polygon
        points="682,418 682,624 628,678 396,678 426,648 624,648 652,620 652,448"
        fill={`url(#${botPat})`}
        clipPath={`url(#${botClip})`}
      />
      <polygon
        points="413.2,477.7 481.2,501.4 475.1,522.7 405.3,505.4"
        fill="currentColor"
      />
      <polygon
        points="542.8,501.4 610.8,477.7 618.7,505.4 548.9,522.7"
        fill="currentColor"
      />
    </svg>
  );
}
