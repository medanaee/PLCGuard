import * as React from "react";
import { cn } from "../lib";

const base = "w-full rounded-md border bg-card px-2.5 text-[13px] outline-none focus:ring-2 focus:ring-primary/40 placeholder:text-muted-foreground";
export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(({ className, ...p }, ref) => (
  <input ref={ref} className={cn(base, "h-8", className)} {...p} />
));
Input.displayName = "Input";
export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(({ className, ...p }, ref) => (
  <textarea ref={ref} className={cn(base, "py-1.5", className)} {...p} />
));
Textarea.displayName = "Textarea";
export const Label = ({ className, ...p }: React.LabelHTMLAttributes<HTMLLabelElement>) => (
  <label className={cn("mb-1 block text-xs text-muted-foreground", className)} {...p} />
);
