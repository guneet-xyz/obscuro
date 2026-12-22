import { RootProvider } from "fumadocs-ui/provider/next"
import type { Metadata } from "next"
import localFont from "next/font/local"

import { TooltipProvider } from "@/components/ui/tooltip"
import { absolutePageUrl, absoluteUrl, SITE_URL } from "@/lib/site"
import { cn } from "@/lib/utils"

import "./globals.css"

const satoshi = localFont({
  src: "./fonts/Satoshi-Variable.woff2",
  variable: "--font-satoshi",
  display: "swap",
})

const clashDisplay = localFont({
  src: "./fonts/ClashDisplay-Variable.woff2",
  variable: "--font-clash-display",
  display: "swap",
})

const iosevka = localFont({
  src: [
    {
      path: "./fonts/IosevkaSS02-Regular.woff2",
      weight: "400",
      style: "normal",
    },
    {
      path: "./fonts/IosevkaSS02-Medium.woff2",
      weight: "500",
      style: "normal",
    },
    {
      path: "./fonts/IosevkaSS02-SemiBold.woff2",
      weight: "600",
      style: "normal",
    },
    { path: "./fonts/IosevkaSS02-Bold.woff2", weight: "700", style: "normal" },
  ],
  variable: "--font-iosevka",
  display: "swap",
})

const DEFAULT_TITLE = "Obscuro — Encrypted secrets for AI agents and Git repos"
const DEFAULT_DESCRIPTION =
  "Encrypted secrets in git that AI coding agents can list, reference, run, and deploy with, without the values entering their context."

export const metadata: Metadata = {
  metadataBase: new URL(`${SITE_URL}/`),
  title: {
    default: DEFAULT_TITLE,
    template: "%s — Obscuro",
  },
  description: DEFAULT_DESCRIPTION,
  alternates: {
    canonical: "./",
  },
  openGraph: {
    type: "website",
    siteName: "Obscuro",
    url: absolutePageUrl("/"),
    title: DEFAULT_TITLE,
    description: DEFAULT_DESCRIPTION,
    images: [
      {
        url: absoluteUrl("/og-image.png"),
        width: 1200,
        height: 630,
        alt: "Obscuro — Secrets your agents can use, without reading them.",
      },
    ],
  },
  twitter: {
    card: "summary_large_image",
    title: DEFAULT_TITLE,
    description: DEFAULT_DESCRIPTION,
    images: [absoluteUrl("/og-image.png")],
  },
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  return (
    <html
      lang="en"
      className={cn(
        satoshi.variable,
        clashDisplay.variable,
        iosevka.variable,
        "dark scroll-smooth",
      )}
      data-scroll-behavior="smooth"
      suppressHydrationWarning
    >
      <body className="min-h-screen bg-background text-foreground antialiased">
        <RootProvider
          search={{
            options: {
              type: "static",
              api: `${process.env.NEXT_PUBLIC_BASE_PATH || ""}/api/search.json`,
            },
          }}
          theme={{
            enabled: false,
          }}
        >
          <TooltipProvider>{children}</TooltipProvider>
        </RootProvider>
      </body>
    </html>
  )
}
