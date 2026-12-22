"use client"

import { Check, Copy } from "lucide-react"
import { useEffect, useRef, useState } from "react"

import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"

interface CopyButtonProps {
  text: string
  className?: string
}

type CopyState = "idle" | "copied" | "failed"

export function CopyButton({ text, className }: CopyButtonProps) {
  const [state, setState] = useState<CopyState>("idle")
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)

  useEffect(() => () => clearTimeout(timer.current), [])

  const handleCopy = async () => {
    clearTimeout(timer.current)
    try {
      await navigator.clipboard.writeText(text)
      setState("copied")
    } catch {
      setState("failed")
    }
    timer.current = setTimeout(() => setState("idle"), 2000)
  }

  const status =
    state === "copied" ? "Copied!" : state === "failed" ? "Copy failed" : ""

  return (
    <>
      <Tooltip>
        <TooltipTrigger
          onClick={handleCopy}
          className={cn(
            "inline-flex shrink-0 cursor-pointer items-center rounded-sm border border-border p-1.5 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
            className,
          )}
          aria-label="Copy to clipboard"
        >
          {state === "copied" ? (
            <Check className="size-3.5 text-terminal" />
          ) : (
            <Copy className="size-3.5 text-muted-foreground" />
          )}
        </TooltipTrigger>
        <TooltipContent>{status || "Copy"}</TooltipContent>
      </Tooltip>
      <span className="sr-only" role="status" aria-live="polite">
        {status}
      </span>
    </>
  )
}
