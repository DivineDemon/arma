import {
  FAQ_ITEMS,
  GITHUB_URL,
  SECURITY_INVARIANTS,
  SITE_CONFIG,
  SITE_URL,
} from "@/lib/site";

export function StructuredData() {
  const jsonLd = {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "WebSite",
        "@id": `${SITE_URL}/#website`,
        url: SITE_URL,
        name: SITE_CONFIG.name,
        description: SITE_CONFIG.shortDescription,
        inLanguage: "en-US",
        publisher: {
          "@id": `${SITE_URL}/#organization`,
        },
      },
      {
        "@type": "Organization",
        "@id": `${SITE_URL}/#organization`,
        name: SITE_CONFIG.name,
        url: SITE_URL,
        logo: {
          "@type": "ImageObject",
          url: `${SITE_URL}/apple-icon`,
          width: 512,
          height: 512,
        },
        sameAs: [GITHUB_URL],
      },
      {
        "@type": "SoftwareApplication",
        "@id": `${SITE_URL}/#software`,
        name: SITE_CONFIG.name,
        alternateName: "arma CLI",
        headline: SITE_CONFIG.tagline,
        description: SITE_CONFIG.longDescription,
        url: SITE_URL,
        downloadUrl: GITHUB_URL,
        codeRepository: GITHUB_URL,
        applicationCategory: "DeveloperApplication",
        applicationSubCategory: "AI Coding Agent Harness",
        operatingSystem: "macOS, Linux",
        programmingLanguage: "Rust",
        softwareRequirements: `Rust ${SITE_CONFIG.msrv}+, Git, C compiler`,
        license: SITE_CONFIG.licenseUrl,
        isAccessibleForFree: true,
        offers: {
          "@type": "Offer",
          price: "0",
          priceCurrency: "USD",
          availability: "https://schema.org/InStock",
        },
        featureList: SECURITY_INVARIANTS.map(
          (inv) => `${inv.title}: ${inv.summary}`
        ),
        author: {
          "@id": `${SITE_URL}/#organization`,
        },
      },
      {
        "@type": "FAQPage",
        "@id": `${SITE_URL}/#faq`,
        mainEntity: FAQ_ITEMS.map((item) => ({
          "@type": "Question",
          name: item.question,
          acceptedAnswer: {
            "@type": "Answer",
            text: item.answer,
          },
        })),
      },
      {
        "@type": "HowTo",
        "@id": `${SITE_URL}/#quickstart`,
        name: "Run arma offline route dry-run and catalog inspection",
        description:
          "Clone arma and verify deterministic FreeOnly routing and model catalog provenance locally with Rust 1.89 and zero API keys.",
        tool: [
          { "@type": "HowToTool", name: "Rust 1.89.0+ (rustup)" },
          { "@type": "HowToTool", name: "Git" },
          { "@type": "HowToTool", name: "C compiler (macOS or Linux)" },
        ],
        step: [
          {
            "@type": "HowToStep",
            position: 1,
            name: "Clone the arma repository",
            text: "git clone https://github.com/DivineDemon/arma && cd arma",
          },
          {
            "@type": "HowToStep",
            position: 2,
            name: "Run the offline route dry-run simulator",
            text: "cargo run -p arma-cli -- route dry-run tests/fixtures/route_sim/scenario.json",
          },
          {
            "@type": "HowToStep",
            position: 3,
            name: "Inspect a saved model catalog snapshot",
            text: "cargo run -p arma-cli -- catalog tests/fixtures/catalog-export/snapshot.json",
          },
        ],
      },
      {
        "@type": "BreadcrumbList",
        "@id": `${SITE_URL}/#breadcrumb`,
        itemListElement: [
          {
            "@type": "ListItem",
            position: 1,
            name: "arma",
            item: SITE_URL,
          },
        ],
      },
    ],
  };

  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
    />
  );
}
