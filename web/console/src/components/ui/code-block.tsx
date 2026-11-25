import * as React from "react";
import { Check, ChevronDown, ChevronUp, Copy } from "lucide-react";
import { cn } from "@/lib/utils";

/** How long "Copied" stays up after a copy. */
export const COPIED_MS = 2000;

/**
 * A command to run (theme §6): dark in both themes (#0f172a / #020617), mono
 * 12 px, one line with an ellipsis until expanded, and a copy icon button
 * that says "Copied" for two seconds, announced through aria-live.
 *
 * `onCopy` runs before the clipboard write, so a caller can mint what the
 * command contains at that moment (the Add devices rule: no code is minted
 * on page load). If it returns a string, that string is copied instead of
 * `code`.
 */
export function CodeBlock({
  code,
  label = "Command",
  onCopy,
  className,
  ...props
}: Omit<React.ComponentProps<"div">, "onCopy" | "children"> & {
  code: string;
  /** What the code is, for the copy button's accessible name. */
  label?: string;
  onCopy?: () => void | string | Promise<void | string>;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const timer = React.useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  );
  React.useEffect(() => () => clearTimeout(timer.current), []);

  const copy = async () => {
    setFailed(false);
    try {
      const replaced = await onCopy?.();
      await navigator.clipboard.writeText(
        typeof replaced === "string" ? replaced : code,
      );
      setCopied(true);
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setCopied(false), COPIED_MS);
    } catch {
      setCopied(false);
      setFailed(true);
    }
  };

  const iconButton =
    "inline-flex size-7 shrink-0 cursor-pointer items-center justify-center rounded-md text-code-foreground/80 hover:bg-white/10 hover:text-code-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&_svg]:size-4";

  return (
    <div
      data-slot="code-block"
      data-expanded={expanded ? "true" : undefined}
      className={cn(
        "flex items-start gap-2 rounded-lg bg-code py-1.5 pr-1.5 pl-3 font-mono text-xs text-code-foreground",
        className,
      )}
      {...props}
    >
      <code
        className={cn(
          "min-w-0 flex-1 py-1.5 leading-5",
          expanded
            ? "break-all whitespace-pre-wrap"
            : "overflow-hidden text-ellipsis whitespace-nowrap",
        )}
      >
        {code}
      </code>
      <button
        type="button"
        className={iconButton}
        aria-expanded={expanded}
        aria-label={expanded ? `Collapse ${label}` : `Show all of ${label}`}
        title={
          expanded
            ? "Show the command on one line again."
            : "Show the whole command, wrapped over several lines."
        }
        onClick={() => setExpanded(!expanded)}
      >
        {expanded ? (
          <ChevronUp aria-hidden="true" />
        ) : (
          <ChevronDown aria-hidden="true" />
        )}
      </button>
      <button
        type="button"
        className={iconButton}
        aria-label={`Copy ${label}`}
        title="Copy the whole command to the clipboard."
        onClick={() => void copy()}
      >
        {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
      </button>
      <span
        aria-live="polite"
        className={copied || failed ? "py-1.5" : "sr-only"}
      >
        {copied ? "Copied" : failed ? "Copy failed" : ""}
      </span>
    </div>
  );
}
