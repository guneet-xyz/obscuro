import Link from "next/link"

import { BrandMark } from "./brand"

export function Nav() {
  return (
    <header className="border-b border-border">
      <div className="mx-auto flex h-16 max-w-4xl items-center justify-between px-6">
        <Link href="/" aria-label="Obscuro home">
          <BrandMark />
        </Link>
        <nav
          aria-label="Main navigation"
          className="flex items-center gap-5 text-sm"
        >
          <Link
            href="/docs/agents"
            className="text-muted-foreground transition-colors hover:text-foreground"
          >
            Agents
          </Link>
          <Link
            href="/docs"
            className="text-muted-foreground transition-colors hover:text-foreground"
          >
            Docs
          </Link>
          <a
            href="https://github.com/guneet-xyz/obscuro"
            className="text-muted-foreground transition-colors hover:text-foreground"
          >
            GitHub
          </a>
        </nav>
      </div>
    </header>
  )
}
