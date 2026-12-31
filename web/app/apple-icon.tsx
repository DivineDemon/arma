import { ImageResponse } from "next/og";

export const size = { width: 512, height: 512 };
export const contentType = "image/png";

export default function AppleIcon() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          backgroundColor: "#0E0D0C",
        }}
      >
        <svg width="512" height="512" viewBox="0 0 1024 1024" fill="none">
          <circle
            cx="512"
            cy="512"
            r="293"
            stroke="#EFECE4"
            strokeWidth="70"
            strokeDasharray="16 16"
          />
          <rect x="492" y="130" width="40" height="158" fill="#EFECE4" />
          <rect x="492" y="736" width="40" height="158" fill="#EFECE4" />
          <rect x="130" y="492" width="158" height="40" fill="#EFECE4" />
          <rect x="736" y="492" width="158" height="40" fill="#EFECE4" />
          <rect x="498" y="310" width="28" height="58" rx="6" fill="#EFECE4" />
          <polygon
            points="396,364 628,364 682,418 682,624 628,678 396,678 342,624 342,418"
            fill="#EFECE4"
          />
          <rect x="376" y="450" width="272" height="100" rx="18" fill="#0E0D0C" />
          <polygon points="413,478 481,501 475,523 405,505" fill="#EFECE4" />
          <polygon points="543,501 611,478 619,505 549,523" fill="#EFECE4" />
        </svg>
      </div>
    ),
    { ...size }
  );
}
