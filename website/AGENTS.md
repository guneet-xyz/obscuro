<!-- BEGIN:nextjs-agent-rules -->

# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` before writing any code. Heed deprecation notices.

<!-- END:nextjs-agent-rules -->

---

# website/

Next.js 16.5.1 + React 19.2.4 + Fumadocs 17 docs site. Statically exported to GitHub Pages. **Versioned independently from the Go CLI** — `.github/workflows/release.yml` excludes `website/**` from CLI version bumps.

## Stack pins (do not casually upgrade)

| Pkg                    | Version | Why pinned                                                                          |
| ---------------------- | ------- | ----------------------------------------------------------------------------------- |
| `next`                 | 16.5.1  | App Router; APIs differ from older training data (see banner above)                 |
| `react` / `react-dom`  | 19.2.4  | RC features used in `_components/`                                                  |
| `fumadocs-{core,ui}`   | 17.0.7  | Docs framework — `core` and `ui` must be the same version                           |
| `fumadocs-mdx`         | 16.1.7  | Has its own version line; 16.x supports `fumadocs-core` 17                          |
| `@fumadocs/mdx-remote` | 1.5.6   | Has its own version line; 1.5.x supports `fumadocs-core` 17                         |
| `shiki`                | 4.x     | Code highlighter, used instead of Fumadocs' default (see `source.config.ts`)        |
| `tailwindcss`          | 4.x     | New `@tailwindcss/postcss` pipeline; **no `tailwind.config.js`** — config is in CSS |
| `pnpm`                 | 10.33.2 | `preinstall` hook rejects npm/yarn                                                  |

## Structure

```
website/
├── content/docs/             # MDX content + meta.json (sidebar order)  → content/docs/AGENTS.md
├── public/                   # Static assets (og-image.png) copied verbatim to out/
├── src/
│   ├── app/                  # Next.js App Router  → src/app/AGENTS.md
│   ├── components/ui/        # shadcn primitives (auto-generated; do not hand-edit)
│   └── lib/{site,source,utils}.ts # URL/markdown helpers; docs collection + fumadocs source loader; `cn()` helper
├── source.config.ts          # Global fumadocs-mdx options — Shiki with the vitesse-dark theme (light+dark)
├── next.config.ts            # withMDX wrapper + static export + GitHub Pages base path
└── out/                      # GENERATED static export — do not edit, do not commit
```

## Commands

```bash
pnpm dev                  # next dev (App Router)
pnpm build                # next build → static export in out/
pnpm lint                 # eslint --max-warnings=0  ← zero warnings enforced in CI
pnpm format:check         # prettier --check
pnpm format:write         # prettier --write
pnpm preview              # build + serve static export locally
pnpm start                # serve existing out/ export
```

## CI (`.github/workflows/website.yml`)

Triggers on pushes and pull requests touching `website/**` or the workflow, and supports manual runs. Runs `pnpm install --frozen-lockfile` → `pnpm lint` → `pnpm format:check` → `pnpm build`. Uploads `out/` and deploys to GitHub Pages on `main`; no deployment secrets are required. Repository Settings → Pages must use GitHub Actions as the source.

## Conventions specific to this site

- **Theme**: `vitesse-dark` for BOTH light and dark mode (intentional, see `source.config.ts`). Do not introduce a separate light theme without product sign-off.
- **Code blocks**: Shiki highlights them at build time — no client-side highlighter. Fumadocs 17's default highlighter (Highlights) also has `vitesse-dark`, but colors about half of our code differently.
- **Fumadocs selectors**: `globals.css` styles Fumadocs' markup (`figure.shiki`, `#nd-toc`, `[data-toc-popover]`, heading buttons). They stop matching without an error when the markup changes, so check each one after a Fumadocs upgrade. Fumadocs reads its colors from `--color-fd-*`, not `--fd-*`.
- **Imports sorted by `@ianvs/prettier-plugin-sort-imports`** — let prettier own ordering; manual reordering will be reverted. `prettier.config.mjs` follows the workspace [Prettier configuration](https://git.guneet.dev/guneet/workspace/src/branch/main/decisions/prettier-configuration.md) decision.
- **Tailwind v4**: utility classes only; styles live in `globals.css` via `@import "tailwindcss"`. No `tailwind.config.js` exists.
- **`shadcn/ui`** components are auto-scaffolded into `src/components/ui/` — re-run `pnpm dlx shadcn@latest add <name>` instead of editing.

## Anti-patterns

- **Do not** import from `next/document`, `pages/_app.tsx`, or other Pages Router APIs — App Router only.
- **Do not** add `"use client"` to MDX content; use it only in `src/app/_components/*.tsx` interactive bits.
- **Do not** bump Fumadocs packages individually; `fumadocs-core`, `fumadocs-ui`, `fumadocs-mdx` and `@fumadocs/mdx-remote` move together, following the [upgrade guides](https://www.fumadocs.dev/docs/upgrade/v17).
- **Do not** use `npm`/`yarn` — `preinstall` hook fails the install (`only-allow pnpm`).
- **Do not** ship secrets in the static export or `NEXT_PUBLIC_*` variables — all deployed files are public.
- **Do not** add runtime-only server features — GitHub Pages serves static files only.
- **Do not** treat docs site changes as CLI changes — they will not bump the Go binary version.

## Notes

- Custom fonts live in `src/app/fonts/` (Satoshi, ClashDisplay, IosevkaSS02). Loaded via `next/font/local` in `src/app/layout.tsx` and bound to `--font-sans` / `--font-mono` on an unlayered `:root` in `globals.css`, because `fumadocs-ui/style.css` redefines both inside `@layer theme`.
- Search uses Fumadocs' static index (ZBSearch) via `src/app/api/search.json/route.ts`, exported at build time and searched in the browser by `src/app/_components/search-dialog.tsx`.
- CI sets `NEXT_PUBLIC_BASE_PATH` and `SITE_URL` from GitHub Pages metadata. Next.js prefixes internal links automatically; plain fetch URLs (such as search) must include the base path explicitly.
- `src/lib/source.ts` defines the docs collection (`fumadocs-mdx/macro`) and is the single source of truth for the docs tree — page lookups, sidebar, search all derive from it. Page content is lazy: use `await page.data.load()` for `body` and `toc`.
