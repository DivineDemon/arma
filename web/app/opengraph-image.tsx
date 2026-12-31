import { ImageResponse } from "next/og";

export const alt =
  "arma — Local-First Rust Engineering Harness for Multi-Model AI Coding";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          backgroundColor: "#0E0D0C",
          color: "#EFECE4",
          padding: "56px 64px",
          border: "8px solid #E5483B",
          fontFamily: "monospace",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "18px" }}>
            <svg width="64" height="64" viewBox="0 0 1024 1024" fill="none">
              <circle
                cx="512"
                cy="512"
                r="293"
                stroke="#E5483B"
                strokeWidth="70"
                strokeDasharray="16 16"
              />
              <rect x="492" y="130" width="40" height="158" fill="#E5483B" />
              <rect x="492" y="736" width="40" height="158" fill="#E5483B" />
              <rect x="130" y="492" width="158" height="40" fill="#E5483B" />
              <rect x="736" y="492" width="158" height="40" fill="#E5483B" />
              <rect x="498" y="310" width="28" height="58" rx="6" fill="#EFECE4" />
              <polygon
                points="396,364 628,364 682,418 682,624 628,678 396,678 342,624 342,418"
                fill="#EFECE4"
              />
              <rect x="376" y="450" width="272" height="100" rx="18" fill="#0E0D0C" />
              <polygon points="408,480 480,498 474,522 402,504" fill="#EFECE4" />
              <polygon points="616,480 544,498 550,522 622,504" fill="#EFECE4" />
            </svg>
            <span
              style={{
                fontSize: "40px",
                fontWeight: 800,
                letterSpacing: "-0.04em",
              }}
            >
              arma
            </span>
          </div>
          <div
            style={{
              display: "flex",
              gap: "12px",
              fontSize: "18px",
              color: "#9B9488",
            }}
          >
            <span>RUST 1.89</span>
            <span>·</span>
            <span>GPL-3.0</span>
            <span>·</span>
            <span style={{ color: "#4FB37B" }}>FREE_ONLY DEFAULT</span>
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          <div
            style={{
              fontSize: "58px",
              fontWeight: 800,
              lineHeight: 1.06,
              letterSpacing: "-0.03em",
              maxWidth: "980px",
            }}
          >
            Local-first Rust harness for multi-model AI coding.
          </div>
          <div
            style={{
              fontSize: "24px",
              color: "#9B9488",
              lineHeight: 1.45,
              maxWidth: "940px",
            }}
          >
            Fail-closed spend limits, OS path confinement, SSRF-blocked egress,
            SQLite WAL durability, and independent verification.
          </div>
        </div>

        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            borderTop: "2px solid #2D2A26",
            paddingTop: "22px",
            fontSize: "18px",
            color: "#9B9488",
          }}
        >
          <span>$ cargo run -p arma-cli -- route dry-run</span>
          <span style={{ color: "#EFECE4" }}>arma.mushoodhanif.com</span>
        </div>
      </div>
    ),
    { ...size }
  );
}
