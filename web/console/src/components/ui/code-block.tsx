import * as React from "react";
import { Check, ChevronDown, ChevronUp, Copy } from "lucide-react";
import { cn } from "@/lib/utils";
import { Hint } from "@/components/ui/hint";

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
 *
 * `disabledReason` turns the copy button off and says why in its tooltip,
 * for a reader who may look but not make what the command contains.
 */
export function CodeBlock({
  code,
  label = "Command",
  onCopy,
  disabledReason,
  className,
  ...props
}: Omit<React.ComponentProps<"div">, "onCopy" | "children"> & {
  code: string;
  /** What the code is, for the copy button's accessible name. */
  label?: string;
  onCopy?: () => void | string | Promise<void | string>;
  /** Copy is refused, for this reason (shown as its tooltip). */
  disabledReason?: string;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  // Why copying failed, when it was something to say: the server refusing to
  // make the code the command carries (enrollment paused, no permission)
  // rather than the clipboard itself. Shown, not swallowed: "Copy failed"
  // alone sends a person to try again, and again.
  const [failReason, setFailReason] = React.useState<string>();
  const timer = React.useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  );
  React.useEffect(() => () => clearTimeout(timer.current), []);

  const copy = async () => {
    setFailed(false);
    setFailReason(undefined);
    let replaced: void | string;
    try {
      replaced = await onCopy?.();
    } catch (err) {
      setCopied(false);
      setFailed(true);
      setFailReason(
        err instanceof Error && err.message ? err.message : undefined,
      );
      return;
    }
    try {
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
    "inline-flex size-7 shrink-0 cursor-pointer items-center disabled:cursor-not-allowed disabled:opacity-50 justify-center rounded-md text-code-foreground/80 hover:bg-white/10 hover:text-code-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&_svg]:size-4";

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
      <Hint
        text={
          expanded
            ? "Show the command on one line again."
            : "Show the whole command, wrapped over several lines."
        }
      >
        <button
          type="button"
          className={iconButton}
          aria-expanded={expanded}
          aria-label={expanded ? `Collapse ${label}` : `Show all of ${label}`}
          onClick={() => setExpanded(!expanded)}
        >
          {expanded ? (
            <ChevronUp aria-hidden="true" />
          ) : (
            <ChevronDown aria-hidden="true" />
          )}
        </button>
      </Hint>
      {disabledReason ? (
        <Hint text={disabledReason}>
          <span className="inline-flex" tabIndex={0}>
            <button
              type="button"
              className={iconButton}
              aria-label={`Copy ${label}`}
              disabled
            >
              <Copy aria-hidden="true" />
            </button>
          </span>
        </Hint>
      ) : (
        <Hint text="Copy the whole command to the clipboard.">
          <button
            type="button"
            className={iconButton}
            aria-label={`Copy ${label}`}
            onClick={() => void copy()}
          >
            {copied ? (
              <Check aria-hidden="true" />
            ) : (
              <Copy aria-hidden="true" />
            )}
          </button>
        </Hint>
      )}
      <span
        aria-live="polite"
        className={copied || failed ? "py-1.5" : "sr-only"}
      >
        {copied
          ? "Copied"
          : failed
            ? failReason
              ? `Not copied: ${failReason}`
              : "Copy failed"
            : ""}
      </span>
    </div>
  );
}
