import { Fragment, type ReactNode } from "react";
import { cn } from "../lib";

const INLINE_RE = /(`[^`]+`|\*\*[^*]+\*\*|__[^_]+__|~~[^~]+~~|\*[^*\n]+\*|_[^_\n]+_|\[[^\]]+\]\(https?:\/\/[^)\s]+\))/g;

function renderInline(text: string): ReactNode[] {
  const parts = text.split(INLINE_RE);
  return parts.map((part, idx) => {
    if (!part) return null;
    if (part.startsWith("`") && part.endsWith("`") && part.length >= 2) {
      return (
        <code key={idx} dir="ltr" className="rounded bg-muted px-1.5 py-0.5 font-mono text-[0.88em]">
          {part.slice(1, -1)}
        </code>
      );
    }
    if ((part.startsWith("**") && part.endsWith("**")) || (part.startsWith("__") && part.endsWith("__"))) {
      return <strong key={idx} className="font-bold">{renderInline(part.slice(2, -2))}</strong>;
    }
    if (part.startsWith("~~") && part.endsWith("~~")) {
      return <del key={idx} className="opacity-75">{renderInline(part.slice(2, -2))}</del>;
    }
    if ((part.startsWith("*") && part.endsWith("*")) || (part.startsWith("_") && part.endsWith("_"))) {
      return <em key={idx} className="italic">{renderInline(part.slice(1, -1))}</em>;
    }
    if (part.startsWith("[")) {
      const m = part.match(/^\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)$/);
      if (m) {
        return (
          <a key={idx} href={m[2]} target="_blank" rel="noreferrer" className="text-primary underline underline-offset-2">
            {m[1]}
          </a>
        );
      }
    }
    return <Fragment key={idx}>{part}</Fragment>;
  });
}

/** Zero-dependency safe React Markdown renderer (headings, bold/italic/strike, code blocks, lists, quotes, links). */
export function Markdown({ content, className }: { content: string; className?: string }) {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    if (line.trimStart().startsWith("```")) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trimStart().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push(
        <pre key={blocks.length} dir="ltr" className="overflow-x-auto rounded-md border bg-background/80 p-2.5 font-mono text-[11.5px] leading-relaxed">
          <code>{codeLines.join("\n")}</code>
        </pre>,
      );
      continue;
    }

    // Blank line
    if (!line.trim()) {
      i++;
      continue;
    }

    // Horizontal rule
    if (/^\s*([-*_])\1{2,}\s*$/.test(line)) {
      blocks.push(<hr key={blocks.length} className="my-1.5 border-border" />);
      i++;
      continue;
    }

    // Headings
    const hm = line.match(/^(#{1,3})\s+(.+)$/);
    if (hm) {
      const lvl = hm[1].length;
      const cls = lvl === 1 ? "text-base font-bold" : lvl === 2 ? "text-sm font-bold" : "text-xs font-bold";
      blocks.push(<div key={blocks.length} className={cls}>{renderInline(hm[2])}</div>);
      i++;
      continue;
    }

    // Blockquote
    if (line.trimStart().startsWith("> ")) {
      const qLines: string[] = [];
      while (i < lines.length && lines[i].trimStart().startsWith("> ")) {
        qLines.push(lines[i].trimStart().slice(2));
        i++;
      }
      blocks.push(
        <blockquote key={blocks.length} className="border-r-2 border-primary/60 pr-2.5 text-muted-foreground">
          {qLines.map((ql, qi) => (
            <div key={qi}>{renderInline(ql)}</div>
          ))}
        </blockquote>,
      );
      continue;
    }

    // Unordered list
    if (/^\s*[-*•]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*•]\s+/, ""));
        i++;
      }
      blocks.push(
        <ul key={blocks.length} className="list-disc space-y-0.5 pr-4">
          {items.map((it, ii) => (
            <li key={ii}>{renderInline(it)}</li>
          ))}
        </ul>,
      );
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
        i++;
      }
      blocks.push(
        <ol key={blocks.length} className="list-decimal space-y-0.5 pr-4">
          {items.map((it, ii) => (
            <li key={ii}>{renderInline(it)}</li>
          ))}
        </ol>,
      );
      continue;
    }

    // Paragraph (consecutive non-special lines)
    const pLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !lines[i].trimStart().startsWith("```") &&
      !lines[i].trimStart().startsWith("> ") &&
      !/^#{1,3}\s+/.test(lines[i]) &&
      !/^\s*[-*•]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i])
    ) {
      pLines.push(lines[i]);
      i++;
    }
    blocks.push(
      <p key={blocks.length} className="leading-relaxed">
        {pLines.map((pl, pi) => (
          <Fragment key={pi}>
            {pi > 0 && <br />}
            {renderInline(pl)}
          </Fragment>
        ))}
      </p>,
    );
  }

  return <div className={cn("space-y-1.5 break-words", className)}>{blocks}</div>;
}
