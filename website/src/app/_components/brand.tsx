import { cn } from "@/lib/utils"

export function BrandMark({ className }: { className?: string }) {
  return (
    <span
      className={cn("flex items-center gap-2 text-sm font-semibold", className)}
    >
      <span
        className="size-2 shrink-0 rounded-full bg-terminal shadow-[0_0_6px_rgba(191,90,242,0.4)]"
        aria-hidden="true"
      />
      Obscuro
    </span>
  )
}
