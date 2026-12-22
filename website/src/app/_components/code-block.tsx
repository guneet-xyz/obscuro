import { cn } from "@/lib/utils"

import { CopyButton } from "./copy-button"

interface CodeBlockProps {
  code: string
  /** Show a $ prompt before the code. Default true */
  prompt?: boolean
  /**
   * Wrap long lines at spaces (with a hanging indent) instead of scrolling
   * horizontally. Default true.
   */
  wrap?: boolean
  className?: string
}

export function CodeBlock({
  code,
  prompt = true,
  wrap = true,
  className,
}: CodeBlockProps) {
  return (
    <div
      className={cn(
        "flex min-w-0 items-start gap-2 rounded-lg border border-border bg-card p-3 font-mono text-xs/relaxed",
        className,
      )}
    >
      {prompt && <span className="shrink-0 text-terminal select-none">$</span>}
      <pre
        className={cn(
          "min-w-0 flex-1 font-mono",
          wrap ? "whitespace-pre-wrap" : "overflow-x-auto",
        )}
      >
        <code className="font-mono">
          {wrap
            ? code.split("\n").map((line, index) => (
                <span
                  key={index}
                  className="block pl-[2ch] indent-[-2ch] wrap-anywhere"
                >
                  {line}
                </span>
              ))
            : code}
        </code>
      </pre>
      <CopyButton text={code} />
    </div>
  )
}
