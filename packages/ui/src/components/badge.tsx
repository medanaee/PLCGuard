import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../lib";

const variants = cva("inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium", {
  variants: {
    tone: {
      neutral: "bg-muted text-muted-foreground",
      ok: "bg-ok/15 text-ok",
      warn: "bg-warn/15 text-warn",
      danger: "bg-danger/15 text-danger",
      info: "bg-primary/15 text-primary",
    },
  },
  defaultVariants: { tone: "neutral" },
});
export const Badge = ({ className, tone, ...p }: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof variants>) => (
  <span className={cn(variants({ tone }), className)} {...p} />
);
