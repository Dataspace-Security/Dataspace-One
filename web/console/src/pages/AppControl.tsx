import { useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError, type AppRuleMatch } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

const MATCH_LABEL: Record<AppRuleMatch, string> = {
  name: "File name",
  path: "Full path",
  sha256: "SHA-256",
};

const PLACEHOLDER: Record<AppRuleMatch, string> = {
  name: "anydesk",
  path: "/opt/games/*",
  sha256: "64 hexadecimal characters",
};

/**
 * App control (0420): the applications stopped (enforce) or recorded
 * (audit) when they start. The switch and the mode are under Security
 * controls; the list travels to each device in its signed ops document.
 */
export function AppControl({ canEdit, onUnauthenticated }: { canEdit: boolean; onUnauthenticated: () => void }) {
  const list = useAsync(() => api.appRules(), [], { onUnauthenticated });
  const [match, setMatch] = useState<AppRuleMatch>("name");
  const [value, setValue] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string>();

  const run = async (fn: () => Promise<unknown>) => {
    setError(undefined);
    try {
      await fn();
      list.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };

  const rules = list.data?.rules ?? [];
  return (
    <section className="space-y-3">
      <h1 className="text-lg font-semibold">App control</h1>
      <p className="text-sm text-muted-foreground">
        Applications listed here are stopped when they start, or only recorded in audit mode. Turn it on and
        choose the mode under <Link className="underline" to="/settings/security">Security controls</Link>.
        Enforced on Linux; Windows and macOS do not act on the list yet. Each start of a listed application
        appears in Events under the app launch channel.
      </p>
      {error && <Notice>{error}</Notice>}
      {list.error && <Notice>{list.error}</Notice>}
      {list.data && rules.length === 0 && <p className="text-sm text-muted-foreground">No applications listed.</p>}
      {rules.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Matched by</th>
              <th>Value</th>
              <th>Note</th>
              <th>Added by</th>
              {canEdit && <th />}
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id} className="border-t">
                <td>{MATCH_LABEL[r.match]}</td>
                <td className="font-mono text-xs break-all">{r.value}</td>
                <td>{r.note}</td>
                <td>{r.created_by}</td>
                {canEdit && (
                  <td className="text-right">
                    <Button size="sm" variant="ghost" onClick={() => void run(() => api.deleteAppRule(r.id))}>
                      Remove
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
          <select aria-label="Match by" value={match} onChange={(e) => setMatch(e.target.value as AppRuleMatch)}>
            {(Object.keys(MATCH_LABEL) as AppRuleMatch[]).map((m) => (
              <option key={m} value={m}>
                {MATCH_LABEL[m]}
              </option>
            ))}
          </select>
          <input
            aria-label="Value"
            className="min-w-72 rounded border px-2 py-1"
            placeholder={PLACEHOLDER[match]}
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
          <input
            aria-label="Note"
            className="rounded border px-2 py-1"
            placeholder="Why (optional)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <Button
            size="sm"
            disabled={!value.trim()}
            onClick={() =>
              void run(async () => {
                await api.addAppRule({ match, value: value.trim(), note: note.trim() });
                setValue("");
                setNote("");
              })
            }
          >
            Add
          </Button>
        </div>
      )}
    </section>
  );
}
