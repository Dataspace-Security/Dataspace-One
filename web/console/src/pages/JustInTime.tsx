import { useEffect, useState } from "react";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { platformApi, remaining, type JitGrant } from "../lib/platformGaps";

const ROLE_TARGETS: Record<string, string[]> = {
  auditor: [],
  analyst: ["admin"],
  admin: [],
};

/**
 * Just-in-time access (PRD 16): ask for a role's permissions or one
 * permission for a stated time, with a reason. Another owner or
 * administrator approves it under Requests; it then works until it runs
 * out, or until it is ended here. Every step is in the audit log.
 */
export function JustInTime({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const mayAsk = session.role === "admin" || session.role === "analyst";
  const [all, setAll] = useState(false);
  const list = useAsync(() => platformApi.jit(all), [all], {
    onUnauthenticated,
    refreshMs: 30000,
  });
  const [kind, setKind] = useState<"role" | "permission">("permission");
  const [target, setTarget] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [reason, setReason] = useState("");
  const [message, setMessage] = useState<{
    tone: "error" | "success";
    text: string;
  }>();
  const [, tick] = useState(0);

  // The countdown moves between refreshes.
  useEffect(() => {
    const t = setInterval(() => tick((n) => n + 1), 30000);
    return () => clearInterval(t);
  }, []);

  const data = list.data;
  const roleOptions = ROLE_TARGETS[session.role] ?? [];
  const live = (data?.grants ?? []).filter((g) => g.live);
  const past = (data?.grants ?? []).filter((g) => !g.live);

  const ask = async () => {
    setMessage(undefined);
    try {
      const r = await platformApi.requestJit({
        kind,
        target,
        minutes,
        reason: reason.trim(),
      });
      setMessage({ tone: "success", text: r.message });
      setReason("");
      list.reload();
    } catch (e) {
      setMessage({
        tone: "error",
        text: e instanceof Error ? e.message : "Could not ask",
      });
    }
  };
  const end = async (g: JitGrant) => {
    try {
      await platformApi.revokeJit(g.id, "ended from the console");
      list.reload();
    } catch (e) {
      setMessage({
        tone: "error",
        text: e instanceof Error ? e.message : "Could not end it",
      });
    }
  };
  const expiresIn = (g: JitGrant) =>
    remaining(
      Math.max(0, (new Date(g.expires_at).getTime() - Date.now()) / 1000),
    );

  return (
    <div className="space-y-4">
      <PageHeader
        title="Just-in-time access"
        description="Ask for more access for a while, with a reason. A second person approves it, and it ends on its own."
      />
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      {list.error ? <Notice>{list.error}</Notice> : null}

      {mayAsk ? (
        <section
          aria-labelledby="jit-ask"
          className="rounded-lg border border-border bg-card p-5"
        >
          <h2 id="jit-ask" className="text-[15px] font-semibold">
            Ask for access
          </h2>
          <div className="mt-3 grid gap-3 lg:grid-cols-2">
            <label className="flex flex-col gap-1 text-[13px] font-medium">
              What
              <Select
                value={kind}
                onValueChange={(v) => {
                  setKind(v as "role" | "permission");
                  setTarget("");
                }}
              >
                <SelectTrigger aria-label="Kind" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="permission">One permission</SelectItem>
                  {roleOptions.length ? (
                    <SelectItem value="role">
                      A role&apos;s permissions
                    </SelectItem>
                  ) : null}
                </SelectContent>
              </Select>
            </label>
            <label className="flex flex-col gap-1 text-[13px] font-medium">
              {kind === "role" ? "Role" : "Permission"}
              <Select
                value={target || "__none__"}
                onValueChange={(v) => setTarget(v === "__none__" ? "" : v)}
              >
                <SelectTrigger aria-label="Target" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">Choose…</SelectItem>
                  {kind === "role"
                    ? roleOptions.map((r) => (
                        <SelectItem key={r} value={r}>
                          {r}
                        </SelectItem>
                      ))
                    : (data?.grantable ?? []).map((p) => (
                        <SelectItem key={p.permission} value={p.permission}>
                          {p.permission} — {p.description}
                        </SelectItem>
                      ))}
                </SelectContent>
              </Select>
            </label>
            <label className="flex flex-col gap-1 text-[13px] font-medium">
              For how many minutes
              <Input
                aria-label="Minutes"
                type="number"
                min={data?.min_minutes ?? 15}
                max={data?.max_minutes ?? 480}
                value={minutes}
                onChange={(e) => setMinutes(Number(e.target.value))}
              />
            </label>
            <label className="flex flex-col gap-1 text-[13px] font-medium lg:col-span-2">
              Why (the approver and the audit log read this)
              <Textarea
                aria-label="Reason"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </label>
          </div>
          <Button
            className="mt-3"
            disabled={!target || reason.trim().length < 15}
            onClick={() => void ask()}
          >
            Ask for approval
          </Button>
        </section>
      ) : (
        <Notice tone="info">
          {session.role === "owner"
            ? "An owner already holds every permission."
            : "An auditor does not take elevated access."}
        </Notice>
      )}

      {isAdmin || session.role === "auditor" ? (
        <label className="flex items-center gap-2 text-[13px]">
          <input
            type="checkbox"
            checked={all}
            onChange={(e) => setAll(e.target.checked)}
          />
          Everyone in this workspace
        </label>
      ) : null}

      <section aria-labelledby="jit-live">
        <h2 id="jit-live" className="text-[15px] font-semibold">
          In force
        </h2>
        {live.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No just-in-time access is in force.
          </p>
        ) : (
          <ul className="space-y-2">
            {live.map((g) => (
              <li
                key={g.id}
                className="flex flex-wrap items-center gap-3 rounded border p-3 text-sm"
              >
                <span className="font-medium">
                  {g.kind === "role" ? `${g.target} role` : g.target}
                </span>
                {all ? <span>{g.user_email}</span> : null}
                <span>{expiresIn(g)} left</span>
                <span className="text-muted-foreground">{g.reason}</span>
                {g.user_id === session.user_id || isAdmin ? (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void end(g)}
                  >
                    End now
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section aria-labelledby="jit-pending">
        <h2 id="jit-pending" className="text-[15px] font-semibold">
          Waiting for approval
        </h2>
        {(data?.pending ?? []).length === 0 ? (
          <p className="text-sm text-muted-foreground">Nothing is waiting.</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {data!.pending.map((p) => (
              <li key={p.id}>
                {p.requested_by_email}:{" "}
                {p.params.kind === "role"
                  ? `${p.params.target} role`
                  : p.params.target}{" "}
                for {p.params.minutes} min — {p.reason}
              </li>
            ))}
          </ul>
        )}
      </section>

      {past.length > 0 ? (
        <section aria-labelledby="jit-past">
          <h2 id="jit-past" className="text-[15px] font-semibold">
            Ended
          </h2>
          <ul className="space-y-1 text-sm text-muted-foreground">
            {past.slice(0, 20).map((g) => (
              <li key={g.id}>
                {g.kind === "role" ? `${g.target} role` : g.target}
                {all ? ` (${g.user_email})` : ""},{" "}
                {new Date(g.starts_at).toLocaleString()} —{" "}
                {g.revoked_at ? "ended early" : "ran out"}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}
