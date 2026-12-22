import { DocsLayout } from "fumadocs-ui/layouts/docs"
import type { ReactNode } from "react"

import { source } from "@/lib/source"

import { BrandMark } from "../_components/brand"

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <DocsLayout
      tree={source.pageTree}
      themeSwitch={{ enabled: false }}
      githubUrl="https://github.com/guneet-xyz/obscuro"
      nav={{
        title: <BrandMark />,
        url: "/",
      }}
    >
      {children}
    </DocsLayout>
  )
}
