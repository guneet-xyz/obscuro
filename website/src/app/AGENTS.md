# website/src/app/

Next.js 16 App Router. One landing page (`page.tsx`) + one docs catch-all (`docs/[[...slug]]/page.tsx`) + static metadata/text routes: search index (`api/search.json/route.ts`), agent guide Markdown (`agents.md/route.ts`), `llms.txt/route.ts`, `robots.ts`, and `sitemap.ts`.

## Layout

```
app/
├── layout.tsx                 # Root: loads 3 local font families, sets <html> + SEO/OpenGraph metadata, wraps Provider
├── page.tsx                   # Static homepage: agent-focused intro, trust bar, install + agent prompt, three-step example, agent workflows, guide links
├── globals.css                # @import "tailwindcss" — sole stylesheet
├── favicon.ico
├── robots.ts                  # Static robots.txt (force-static) pointing at sitemap.xml
├── sitemap.ts                 # Static sitemap.xml (force-static) listing homepage, /agents.md, /llms.txt, and all docs pages with trailing slashes
├── fonts/                     # 6 .woff2 files (Satoshi, ClashDisplay, IosevkaSS02 ×4 weights)
├── _components/               # PAGE-LOCAL components (underscore = excluded from routing)
│   ├── brand.tsx              # BrandMark (dot + wordmark) shared by nav.tsx and docs/layout.tsx
│   ├── nav.tsx                # Top navigation bar
│   ├── footer.tsx             # Site footer
│   ├── provider.tsx           # Client wrapper around fumadocs RootProvider (static search dialog, no theme switching)
│   ├── search-dialog.tsx      # Ctrl+K dialog; searches the exported index in the browser
│   ├── code-block.tsx         # Static terminal/code snippet wrapper (wraps long lines by default)
│   └── copy-button.tsx        # Client component clipboard copy button
├── docs/
│   ├── layout.tsx             # fumadocs <DocsLayout> with sidebar from src/lib/source.ts
│   └── [[...slug]]/page.tsx   # Optional-catch-all → resolves MDX via fumadocs `source.getPage(slug)`
├── agents.md/route.ts         # Raw Markdown of content/docs/agents.mdx (frontmatter stripped, /docs links absolutized with trailing slashes)
├── llms.txt/route.ts          # llms.txt index pointing at /agents.md and every docs page with trailing slashes
└── api/search.json/route.ts   # fumadocs static search index — exports staticGET as GET
```

## Conventions

- Keep the homepage concise and static: no decorative animations or repeated marketing sections. Use Client Components only for interactive controls such as copying commands.
- `_components/` (underscore prefix) is the **only** sanctioned home for non-routing components used by pages here. Shared/cross-route UI goes to `src/components/ui/` (shadcn) instead.
- Fonts are loaded via `next/font/local` in `layout.tsx` and exposed as CSS variables — reference them from Tailwind classes (`font-sans`, `font-display`, `font-mono`), never via raw `font-family` declarations.
- The docs route uses Next 16's **double-bracket optional catch-all** `[[...slug]]` — `app/docs` and `app/docs/installation` both resolve here. Do not add `app/docs/page.tsx`; it will conflict.
- `api/search.json/route.ts` exports the fumadocs `staticGET` handler with `dynamic = "force-static"` for GitHub Pages. `_components/search-dialog.tsx` loads it from the base-path-prefixed URL with `useStaticSearch()`. Customize indexed content via the loader in `src/lib/source.ts`.

- `agents.md/` and `llms.txt/` are route segments whose names include the file extension, so the static export writes `out/agents.md` and `out/llms.txt`. Absolute URLs come from `src/lib/site.ts` (`SITE_URL`).
- Keep `content/docs/agents.mdx` plain Markdown (no MDX components): `/agents.md` serves its raw source to agents.

## Anti-patterns

- **Do not** add `page.tsx` next to `[[...slug]]/page.tsx` — Next will throw an "intercepted route" build error.
- **Do not** mix `"use client"` into `layout.tsx` — root layout must stay a Server Component (font loading depends on it).
- **Do not** import font files directly in components — go through `layout.tsx` so they're hoisted into `<head>`.
- **Do not** drop a folder without an underscore prefix here unless you intend it to become a route (App Router treats every dir as a route segment).
