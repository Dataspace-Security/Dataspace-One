import { useState } from "react";
import {
  api,
  ApiError,
  type PartnerTemplate,
  type TemplateAdoptResult,
  type TemplateVersion,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

type Overrides = Record<string, Record<string, unknown>>;

/**
 * PRD 45, the customer's side of templates: what its partners offer, the
 * version it follows, and adopting one -- previewed first, as a policies
 * import is, then applied as this workspace's own policies. Only the fields
 * a version allows can be set here; a policy a newer version drops stays,
 * turned off.
 */
export function OfferedTemplates({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => api.offeredTemplates(), [], {
    onUnauthenticated,
  });
  const [open, setOpen] = useState<PartnerTemplate>();
  const [version, setVersion] = useState<TemplateVersion>();
  const [overrides, setOverrides] = useState<Overrides>({});
  const [plan, setPlan] = useState<TemplateAdoptResult>();
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();

  const review = async (t: PartnerTemplate) => {
    setError(undefined);
    setNote(undefined);
    setPlan(undefined);
    try {
      const out = await api.offeredTemplateVersion(t.id);
      setOpen(t);
      setVersion(out.version);
      setOverrides(out.adoption?.overrides ?? {});
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Could not load that template.",
      );
    }
  };

  const adopt = async (mode: "plan" | "apply") => {
    if (!open || !version) return;
    setError(undefined);
    try {
      const out = await api.adoptTemplate(open.id, mode, {
        version: version.version,
        overrides,
      });
      setPlan(out);
      if (mode === "apply") {
        setNote(`${open.name} version ${out.version} adopted.`);
        list.reload();
      }
    } catch (err) {
      if (
        err instanceof ApiError &&
        err.body &&
        typeof err.body === "object" &&
        "plan" in err.body
      ) {
        setPlan(err.body as TemplateAdoptResult);
      }
      setError(
        err instanceof ApiError ? err.message : "The template was not adopted.",
      );
    }
  };

  const setField = (policy: string, field: string, value: unknown) => {
    setPlan(undefined);
    setOverrides((cur) => ({
      ...cur,
      [policy]: { ...(cur[policy] ?? {}), [field]: value },
    }));
  };

  const templates = list.data?.templates ?? [];
  if (list.data && templates.length === 0) return null;

  return (
    <section className="space-y-3">
      <h2 className="text-base font-semibold">Templates from your partners</h2>
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left">
            <th>Template</th>
            <th>From</th>
            <th>You follow</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {templates.map((t) => (
            <tr key={t.id} className="border-t">
              <td>
                {t.name}
                {t.description && (
                  <div className="text-xs text-muted-foreground">
                    {t.description}
                  </div>
                )}
              </td>
              <td>{t.partner_name}</td>
              <td>
                {t.adopted_version
                  ? `version ${t.adopted_version}`
                  : "not adopted"}
                {!!t.adopted_version &&
                  t.adopted_version < t.latest_version && (
                    <span className="ml-2 text-xs font-medium">
                      version {t.latest_version} available
                    </span>
                  )}
              </td>
              <td className="space-x-2 text-right">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void review(t)}
                >
                  Review
                </Button>
                {canEdit && !!t.adopted_version && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      void api
                        .stopFollowingTemplate(t.id)
                        .then(() => list.reload())
                        .catch((err) =>
                          setError(
                            err instanceof ApiError
                              ? err.message
                              : "That did not work.",
                          ),
                        )
                    }
                  >
                    Stop following
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {open && version && (
        <div
          className="space-y-3 rounded border p-3 text-sm"
          aria-label={`Review ${open.name}`}
        >
          <div className="font-medium">
            {open.name}, version {version.version}
          </div>
          {version.notes && (
            <p className="text-muted-foreground">{version.notes}</p>
          )}
          {version.kind === "playbooks" ? (
            <table className="w-full">
              <thead>
                <tr className="text-left">
                  <th>Playbook</th>
                  <th>Runs when</th>
                  <th>Does</th>
                  <th>On</th>
                </tr>
              </thead>
              <tbody>
                {(version.document.playbooks ?? []).map((p) => {
                  const o = overrides[p.name] ?? {};
                  const can =
                    canEdit && version.overridable.includes("enabled");
                  return (
                    <tr key={p.name} className="border-t">
                      <td>{p.name}</td>
                      <td>
                        {p.triggers.join(" or ")}
                        {p.min_severity ? `, ${p.min_severity} and above` : ""}
                      </td>
                      <td>
                        {p.steps
                          .map((st) =>
                            st.type === "notify"
                              ? `notify ${st.route_kind}`
                              : st.type === "ticket"
                                ? `ticket in ${st.destination}`
                                : `tag ${st.tag}`,
                          )
                          .join(", ")}
                      </td>
                      <td>
                        {can ? (
                          <input
                            type="checkbox"
                            aria-label={`${p.name} on`}
                            checked={(o.enabled as boolean) ?? p.enabled}
                            onChange={(e) =>
                              setField(p.name, "enabled", e.target.checked)
                            }
                          />
                        ) : p.enabled ? (
                          "yes"
                        ) : (
                          "no"
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          ) : (
            <table className="w-full">
              <thead>
                <tr className="text-left">
                  <th>Policy</th>
                  <th>Severity</th>
                  <th>Stage</th>
                  <th>On</th>
                </tr>
              </thead>
              <tbody>
                {(version.document.policies ?? []).map((p) => {
                  const o = overrides[p.name] ?? {};
                  const can = (f: string) =>
                    canEdit && version.overridable.includes(f as never);
                  return (
                    <tr key={p.name} className="border-t">
                      <td>{p.name}</td>
                      <td>
                        {can("severity") ? (
                          <Select
                            value={(o.severity as string) ?? p.severity}
                            onValueChange={(v) =>
                              setField(p.name, "severity", v)
                            }
                          >
                            <SelectTrigger
                              size="sm"
                              aria-label={`${p.name} severity`}
                            >
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              {["low", "medium", "high", "critical"].map(
                                (s) => (
                                  <SelectItem key={s} value={s}>
                                    {s}
                                  </SelectItem>
                                ),
                              )}
                            </SelectContent>
                          </Select>
                        ) : (
                          p.severity
                        )}
                      </td>
                      <td>
                        {can("stage") ? (
                          <Select
                            value={(o.stage as string) ?? p.stage ?? "enforce"}
                            onValueChange={(v) => setField(p.name, "stage", v)}
                          >
                            <SelectTrigger
                              size="sm"
                              aria-label={`${p.name} stage`}
                            >
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              {["simulate", "notify", "enforce"].map((s) => (
                                <SelectItem key={s} value={s}>
                                  {s}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        ) : (
                          (p.stage ?? "enforce")
                        )}
                      </td>
                      <td>
                        {can("enabled") ? (
                          <input
                            type="checkbox"
                            aria-label={`${p.name} on`}
                            checked={(o.enabled as boolean) ?? p.enabled}
                            onChange={(e) =>
                              setField(p.name, "enabled", e.target.checked)
                            }
                          />
                        ) : p.enabled ? (
                          "yes"
                        ) : (
                          "no"
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}

          {plan && (
            <div className="space-y-1">
              <div className="font-medium">
                {plan.plan.applied
                  ? "Applied"
                  : plan.plan.valid
                    ? "Ready to adopt"
                    : "Cannot adopt"}
              </div>
              <ul>
                {plan.plan.changes.map((c) => (
                  <li key={c.name}>
                    {c.name}: {c.action}
                    {c.fields?.length ? ` (${c.fields.join(", ")})` : ""}
                    {c.uses?.length ? ` (${c.uses.join("; ")})` : ""}
                    {c.error && (
                      <span className="text-tone-danger-fg"> — {c.error}</span>
                    )}
                  </li>
                ))}
              </ul>
              {!!plan.dropped?.length && (
                <p className="text-muted-foreground">
                  No longer in the template, kept and turned off:{" "}
                  {plan.dropped.join(", ")}
                </p>
              )}
            </div>
          )}

          {canEdit && (
            <div className="space-x-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => void adopt("plan")}
              >
                Preview
              </Button>
              <Button
                size="sm"
                disabled={!plan?.plan.valid || plan.plan.applied}
                onClick={() => void adopt("apply")}
              >
                Adopt version {version.version}
              </Button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
