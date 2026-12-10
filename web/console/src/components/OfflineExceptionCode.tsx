import { useState } from "react";
import { api, type OfflineExceptionCode as Code } from "../lib/api";
import { absoluteTime } from "../lib/format";
import { DURATIONS, durationWords } from "../lib/exceptions";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Hint } from "@/components/ui/hint";

/** handleExceptionCode and the agent's offline check: one device, one
 *  policy, one use, until the chosen expiry. */
export const OFFLINE_CODE_HINT =
  "Makes a one-use code that, typed into the block panel on this device, lifts one policy there until the time you pick, without the device reaching the server.";

/**
 * "Generate offline code", for the device drawer.
 *
 * For a person whose device cannot reach the organisation: an administrator
 * picks the policy and how long, gives a reason (it goes in the audit log),
 * and reads the person the code. They type it into "Enter an exception code"
 * on the block panel; the agent checks it offline -- it works on this device
 * only, for this policy, once, until the time shown -- and lifts the policy
 * until then.
 *
 * The code is shown here once and kept nowhere: not in the audit log, not on
 * the server. Revoke it from Exception requests if it is no longer needed.
 */
export function OfflineExceptionCode({ deviceId }: { deviceId: string }) {
  const [open, setOpen] = useState(false);
  const [policies, setPolicies] = useState<{ id: string; name: string }[]>();
  const [policyId, setPolicyId] = useState("");
  const [duration, setDuration] = useState<string>("1h");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [code, setCode] = useState<Code>();

  const start = async () => {
    setOpen(true);
    setError(undefined);
    try {
      const list = await api.policies();
      const named = list.map((p) => ({ id: p.ID, name: p.Name }));
      setPolicies(named);
      setPolicyId(named[0]?.id ?? "");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load policies");
    }
  };

  const generate = async () => {
    setBusy(true);
    setError(undefined);
    try {
      setCode(
        await api.deviceExceptionCode(deviceId, {
          policy_id: policyId,
          duration,
          reason: reason.trim(),
        }),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not issue a code");
    } finally {
      setBusy(false);
    }
  };

  if (!open) {
    return (
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ margin: "8px 0 0" }}
      >
        <Hint text={OFFLINE_CODE_HINT}>
          <button type="button" className="linklike" onClick={start}>
            Generate offline code
          </button>
        </Hint>{" "}
        — an exception for this device when it cannot reach the server.
      </p>
    );
  }

  if (code) {
    return (
      <section aria-label="Offline exception code" style={{ marginTop: 8 }}>
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          Read this to the person. It works once, on this device only, for “
          {code.policy_name}” until {absoluteTime(code.expires_at)}. It is not
          shown again.
        </p>
        <p
          className="mono"
          data-testid="offline-code"
          style={{ fontSize: 20, letterSpacing: "0.08em", margin: "6px 0" }}
        >
          {code.code}
        </p>
        <Button
          variant="outline"
          size="sm"
          type="button"
          onClick={() => {
            setCode(undefined);
            setOpen(false);
            setReason("");
          }}
        >
          Done
        </Button>
      </section>
    );
  }

  return (
    <section aria-label="Generate offline code" style={{ marginTop: 8 }}>
      <div className="approval-actions">
        <Select
          value={policyId}
          onValueChange={setPolicyId}
          disabled={!policies || policies.length === 0}
        >
          <SelectTrigger aria-label="Policy" className="w-fit min-w-[160px]">
            <SelectValue placeholder="Policy" />
          </SelectTrigger>
          <SelectContent>
            {(policies ?? []).map((p) => (
              <SelectItem key={p.id} value={p.id}>
                {p.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={duration} onValueChange={setDuration}>
          <SelectTrigger
            aria-label="For how long"
            className="w-fit min-w-[130px]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {DURATIONS.map((d) => (
              <SelectItem key={d} value={d}>
                {durationWords(d)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          type="text"
          aria-label="Reason (recorded in the audit log)"
          placeholder="Reason (recorded in the audit log)"
          maxLength={500}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
        <Button
          variant="outline"
          size="sm"
          type="button"
          disabled={busy || !policyId || !reason.trim()}
          onClick={generate}
        >
          Generate
        </Button>
        <Button
          variant="outline"
          size="sm"
          type="button"
          onClick={() => setOpen(false)}
        >
          Cancel
        </Button>
      </div>
      {error ? (
        <p
          className="text-xs font-semibold text-destructive mt-1.5"
          style={{ margin: "6px 0 0" }}
        >
          {error}
        </p>
      ) : null}
    </section>
  );
}
