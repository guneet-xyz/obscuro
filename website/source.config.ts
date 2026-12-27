import { createShikiHighlighter } from "fumadocs-core/highlight/shiki"
import { rehypeCodeFromHighlighter } from "fumadocs-core/mdx-plugins/rehype-code.core"
import { defineConfig } from "fumadocs-mdx/config"
import { createHighlighter } from "shiki"

// Fumadocs' default highlighter colours shell code differently from Shiki.
const highlighter = createShikiHighlighter(
  () => createHighlighter({ themes: [], langs: [] }),
  {
    themes: { light: "vitesse-dark", dark: "vitesse-dark" },
    defaultColor: false,
  },
)

export default defineConfig({
  mdxOptions: {
    rehypeCodeOptions: false,
    rehypePlugins: (plugins) => [
      () =>
        rehypeCodeFromHighlighter(({ transformers }) =>
          highlighter.override({ transformers }),
        ),
      ...plugins,
    ],
  },
})
