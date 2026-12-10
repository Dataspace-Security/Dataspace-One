import { useState } from "react";
import { api, ApiError, type TemplateField } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const FIELDS: Record<
  "policies" | "playbooks",
  { field: TemplateField; label: string }[]
> = {
  policies: [
    { field: "stage", label: "Stage (simulate, notify, enforce)" },
    { field: "enabled", label: "On or off" },
    { field: "severity", label: "Severity" },
    { field: "eval_order", label: "Evaluation order" },
  ],
  playbooks: [
    { field: "enabled", label: "On or off" },
    { field: "min_severity", label: "Lowest severity it runs for" },
    { field: "min_risk", label: "Lowest risk score it runs for" },
  ],
};

/**
 * PRD 45, a partner admin publishing policy templates. A version is a
 * policies file -- the one Policies → Export writes -- and the fields
 * customers may set for themselves. Published versions never change.
 */
export function PartnerTemplates({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => api.partnerTemplates(), [], {
    onUnauthenticated,
  });
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [kind, setKind] = useState<"policies" | "playbooks">("policies");
  const [publishing, setPublishing] = useState<string>();
  const [overridable, setOverridable] = useState<TemplateField[]>(["stage"]);
  const [notes, setNotes] = useState("");
  const [file, setFile] = useState<File>();

  const run = async (fn: () => Promise<unknown>, done?: string) => {
    setError(undefined);
    setNote(undefined);
    try {
      await fn();
      if (done) setNote(done);
      list.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };

  const publish = (id: string) =>
    run(async () => {
      if (!file) throw new ApiError(400, "Choose a policies file first.");
      let document: unknown;
      try {
        document = JSON.parse(await file.text());
      } catch {
        throw new ApiError(
          400,
          "That file is not JSON. For policies, use the file Policies → Export writes; for playbooks, a dssone.playbooks/v1 file.",
        );
      }
      const out = await api.publishTemplateVersion(id, {
        document,
        overridable,
        notes,
      });
      setPublishing(undefined);
      setFile(undefined);
      setNotes("");
      setNote(`Version ${out.version} published. Customers see it now.`);
    });

  const templates = list.data?.templates ?? [];
  return (
    <section className="space-y-3">
      <h2 className="text-base font-semibold">Policy templates</h2>
      <p className="text-sm text-muted-foreground">
        Policies you publish for your customers to adopt. Each customer decides
        whether to adopt a version, and may change only the fields you allow.
      </p>
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}

      {templates.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Template</th>
              <th className="text-right">Latest version</th>
              <th className="text-right">Customers following</th>
              {canEdit && <th />}
            </tr>
          </thead>
          <tbody>
            {templates.map((t) => (
              <tr key={t.id} className="border-t align-top">
                <td>
                  <div>
                    {t.name}{" "}
                    <span className="text-xs text-muted-foreground">
                      (
                      {t.kind === "playbooks"
                        ? "response playbooks"
                        : "policies"}
                      )
                    </span>
                  </div>
                  {t.description && (
                    <div className="text-xs text-muted-foreground">
                      {t.description}
                    </div>
                  )}
                  {publishing === t.id && (
                    <div
                      className="mt-2 space-y-2 rounded border p-2"
                      aria-label={`Publish ${t.name}`}
                    >
                      <Input
                        type="file"
                        accept=".json,application/json"
                        aria-label="Policies file"
                        onChange={(e) => setFile(e.target.files?.[0])}
                      />
                      <fieldset className="space-y-1">
                        <legend className="text-xs">Customers may set</legend>
                        {FIELDS[
                          t.kind === "playbooks" ? "playbooks" : "policies"
                        ].map((f) => (
                          <label
                            key={f.field}
                            className="flex items-center gap-2"
                          >
                            <input
                              type="checkbox"
                              checked={overridable.includes(f.field)}
                              onChange={(e) =>
                                setOverridable(
                                  e.target.checked
                                    ? [...overridable, f.field]
                                    : overridable.filter((x) => x !== f.field),
                                )
                              }
                            />
                            {f.label}
                          </label>
                        ))}
                      </fieldset>
                      <textarea
                        aria-label="What changed"
                        className="w-full rounded border px-2 py-1"
                        placeholder="What changed in this version"
                        value={notes}
                        onChange={(e) => setNotes(e.target.value)}
                      />
                      <div className="space-x-2">
                        <Button size="sm" onClick={() => void publish(t.id)}>
                          Publish version {t.latest_version + 1}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => setPublishing(undefined)}
                        >
                          Cancel
                        </Button>
                      </div>
                    </div>
                  )}
                </td>
                <td className="text-right">{t.latest_version || "none yet"}</td>
                <td className="text-right">{t.adoptions}</td>
                {canEdit && (
                  <td className="space-x-2 text-right">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setPublishing(t.id)}
                    >
                      Publish a version
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        if (
                          window.confirm(
                            `Stop offering ${t.name}? Customers that adopted it keep their policies.`,
                          )
                        )
                          void run(() => api.archivePartnerTemplate(t.id));
                      }}
                    >
                      Stop offering
                    </Button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {canEdit && (
        <div className="flex flex-wrap items-end gap-2 text-sm">
          <Select
            value={kind}
            onValueChange={(v) => setKind(v as "policies" | "playbooks")}
          >
            <SelectTrigger aria-label="Template kind" size="sm">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="policies">Policies</SelectItem>
              <SelectItem value="playbooks">Response playbooks</SelectItem>
            </SelectContent>
          </Select>
          <input
            aria-label="Template name"
            className="rounded border px-2 py-1"
            placeholder="Template name"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <input
            aria-label="Template description"
            className="min-w-64 rounded border px-2 py-1"
            placeholder="What it is for"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
          <Button
            size="sm"
            disabled={!name.trim()}
            onClick={() =>
              void run(async () => {
                await api.createPartnerTemplate({
                  name: name.trim(),
                  description: description.trim(),
                  kind,
                });
                setName("");
                setDescription("");
              }, "Template created. Publish its first version to offer it.")
            }
          >
            New template
          </Button>
        </div>
      )}
    </section>
  );
}
