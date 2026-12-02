import { useEffect, useState } from "react";
import { MessageCircleQuestion } from "lucide-react";
import { selfServiceApi } from "../lib/api-p4";
import { dayLabel } from "../lib/format";
import { Notice } from "./ui";
import { InfoTooltip } from "./InfoTooltip";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";

const MAX = 1000;

/**
 * "Why this policy exists, for employees" (GA18): one plain paragraph an
 * administrator writes for the people the policy affects. It appears under
 * the policy's name on their My activity page. Saved on its own, beside the
 * policy: rewording it is not a rule change and publishes nothing.
 */
export function EmployeeExplanationCard({
  policyId,
  className,
}: {
  policyId: string;
  className?: string;
}) {
  const [saved, setSaved] = useState<string | undefined>();
  const [text, setText] = useState("");
  const [meta, setMeta] = useState<{ at?: string; by?: string }>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState(false);

  useEffect(() => {
    let cancelled = false;
    selfServiceApi
      .policyExplanation(policyId)
      .then((e) => {
        if (cancelled) return;
        setSaved(e.body);
        setText(e.body);
        setMeta({ at: e.updated_at, by: e.updated_by_email });
      })
      .catch((err) => {
        if (!cancelled)
          setError(err instanceof Error ? err.message : "Could not load it");
      });
    return () => {
      cancelled = true;
    };
  }, [policyId]);

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setDone(false);
    try {
      const e = await selfServiceApi.setPolicyExplanation(
        policyId,
        text.trim(),
      );
      setSaved(e.body);
      setText(e.body);
      setMeta({ at: e.updated_at, by: e.updated_by_email });
      setDone(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save it");
    } finally {
      setBusy(false);
    }
  };

  const dirty = saved !== undefined && text.trim() !== saved;

  return (
    <section className={className} aria-labelledby="pe-explain">
      <div className="mb-1 flex items-center gap-2">
        <MessageCircleQuestion
          size={16}
          aria-hidden="true"
          className="text-primary"
        />
        <h3 id="pe-explain" className="m-0 text-[15px] font-semibold">
          Why it exists, for employees
        </h3>
      </div>
      <p className="m-0 mb-3 text-[13px] text-foreground-secondary">
        Shown under this policy&rsquo;s name on the My activity page of the
        people it applies to. Say why it exists and what is fine instead. Saving
        it changes no rule and publishes nothing.
      </p>
      <Textarea
        aria-label="Why it exists, for employees"
        value={text}
        maxLength={MAX}
        rows={3}
        disabled={saved === undefined && !error}
        onChange={(e) => {
          setText(e.target.value);
          setDone(false);
        }}
        placeholder="For example: personal accounts are outside the company's control. The company's own Google Drive is fine."
      />
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <span className="text-xs text-muted-foreground tabular-nums">
          {text.length}/{MAX}
        </span>
        {meta.at ? (
          <span className="text-xs text-muted-foreground">
            Last changed {dayLabel(meta.at, { time: true })}
            {meta.by ? ` by ${meta.by}` : ""}
          </span>
        ) : null}
        {done ? (
          <span role="status" className="text-xs text-tone-success-fg">
            Saved.
          </span>
        ) : null}
        <span className="grow" />
        <InfoTooltip text="Saves this explanation now, on its own; the policy's rule and its published version are not changed.">
          <Button size="sm" onClick={save} disabled={busy || !dirty}>
            {busy ? "Saving…" : "Save explanation"}
          </Button>
        </InfoTooltip>
      </div>
      {error ? (
        <div className="mt-2">
          <Notice>{error}</Notice>
        </div>
      ) : null}
    </section>
  );
}
