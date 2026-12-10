import { useState } from "react";
import { api, ApiError } from "../lib/api";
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

/**
 * PRD 45, a customer organisation: several workspaces grouped under one
 * name. Each workspace keeps its own data, people and settings; figures are
 * shown only for workspaces you are a member of. Owners group workspaces
 * they own (with an email-proven sign-in, as switching asks).
 */
export function OrganizationPage({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const view = useAsync(() => api.organization(), [], { onUnauthenticated });
  const [name, setName] = useState("");
  const [attach, setAttach] = useState("");
  const [error, setError] = useState<string>();
  const [note, setNote] = useState<string>();

  const run = async (fn: () => Promise<unknown>, done: string) => {
    setError(undefined);
    setNote(undefined);
    try {
      await fn();
      setNote(done);
      view.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };

  const d = view.data;
  const org = d?.organization;
  return (
    <section className="space-y-3">
      <h1 className="text-lg font-semibold">Organisation</h1>
      <p className="text-sm text-muted-foreground">
        Group the workspaces of one company — a region, a subsidiary, a test
        workspace — under one name. Each workspace keeps its own devices,
        people, policies and audit trail; a partner you work with sees them
        together.
      </p>
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}
      {view.error && <Notice>{view.error}</Notice>}

      {d && !org && (
        <div className="space-y-2 text-sm">
          <p>This workspace belongs to no organisation.</p>
          {d.can_change && (
            <div className="flex gap-2">
              <input
                aria-label="Organisation name"
                className="rounded border px-2 py-1"
                placeholder="Acme Group"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <Button
                size="sm"
                disabled={!name.trim()}
                onClick={() =>
                  void run(
                    () => api.createOrganization(name.trim()),
                    "Organisation created.",
                  )
                }
              >
                Create organisation
              </Button>
            </div>
          )}
        </div>
      )}

      {org && (
        <>
          <div className="text-base font-medium">{org.name}</div>
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Workspace</th>
                <th>Your role</th>
                <th className="text-right">Devices</th>
                <th className="text-right">Reporting</th>
                <th className="text-right">Open incidents</th>
                {d?.can_change && <th />}
              </tr>
            </thead>
            <tbody>
              {d?.workspaces.map((w) => (
                <tr key={w.id} className="border-t">
                  <td>
                    {w.name}{" "}
                    {w.current && (
                      <span className="text-xs text-muted-foreground">
                        (this one)
                      </span>
                    )}
                  </td>
                  <td>{w.role ?? "not a member"}</td>
                  <td className="text-right">{w.devices ?? "–"}</td>
                  <td className="text-right">{w.reporting ?? "–"}</td>
                  <td className="text-right">{w.open_incidents ?? "–"}</td>
                  {d?.can_change && (
                    <td className="text-right">
                      {(w.current || w.role === "owner") && (
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => {
                            if (
                              window.confirm(
                                `Take ${w.name} out of ${org.name}? Its data is not touched.`,
                              )
                            )
                              void run(
                                () => api.detachWorkspace(w.slug),
                                `${w.name} taken out.`,
                              );
                          }}
                        >
                          Take out
                        </Button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          {d?.can_change &&
            (d.attachable.length > 0 ? (
              <div className="flex gap-2 text-sm">
                <Select
                  value={attach || "__none__"}
                  onValueChange={(v) => setAttach(v === "__none__" ? "" : v)}
                >
                  <SelectTrigger aria-label="Workspace to add" size="sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="__none__">
                      Choose a workspace you own
                    </SelectItem>
                    {d.attachable.map((a) => (
                      <SelectItem key={a.slug} value={a.slug}>
                        {a.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Button
                  size="sm"
                  disabled={!attach}
                  onClick={() =>
                    void run(
                      () => api.attachWorkspace(attach),
                      "Workspace added.",
                    )
                  }
                >
                  Add to organisation
                </Button>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                To add another workspace, you must own it and have signed in
                with an emailed code.
              </p>
            ))}
        </>
      )}
    </section>
  );
}
