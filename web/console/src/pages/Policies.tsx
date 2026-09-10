import { useState } from "react";
import { api, policyApi, type Policy, type SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";
import {
  PolicyEditor,
  emptyEditorState,
  type EditorState,
} from "./PolicyEditor";

type Editing =
  | { mode: "closed" }
  | { mode: "new" }
  | { mode: "edit"; id: string; state: EditorState };

export function Policies({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const policies = useAsync(() => api.policies(), [], { onUnauthenticated });
  const [editing, setEditing] = useState<Editing>({ mode: "closed" });
  const [error, setError] = useState<string | undefined>();

  const isAdmin = session.role === "owner" || session.role === "admin";

  const openEdit = async (policy: Policy) => {
    setError(undefined);
    try {
      const detail = await policyApi.get(policy.ID);
      setEditing({
        mode: "edit",
        id: policy.ID,
        state: stateFromDetail(detail),
      });
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not open the policy",
      );
    }
  };

  const remove = async (policy: Policy) => {
    setError(undefined);
    try {
      await policyApi.remove(policy.ID);
      policies.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = policies.data ?? [];
  const enabled = rows.filter((p) => p.Enabled).length;

  return (
    <>
      <PageHead
        title="Policies"
        subtitle={`${rows.length} defined · ${enabled} enabled and included in the next bundle`}
        actions={
          isAdmin && editing.mode === "closed" ? (
            <button
              className="button button-primary"
              onClick={() => setEditing({ mode: "new" })}
            >
              New policy
            </button>
          ) : null
        }
      />

      {error ? <Notice>{error}</Notice> : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Editing policies requires an admin role. What is enabled here decides
          what every endpoint enforces.
        </Notice>
      ) : null}

      {editing.mode === "new" ? (
        <PolicyEditor
          initial={emptyEditorState()}
          onSaved={() => {
            setEditing({ mode: "closed" });
            policies.reload();
          }}
          onCancel={() => setEditing({ mode: "closed" })}
        />
      ) : null}

      {editing.mode === "edit" ? (
        <PolicyEditor
          initial={editing.state}
          policyId={editing.id}
          onSaved={() => {
            setEditing({ mode: "closed" });
            policies.reload();
          }}
          onCancel={() => setEditing({ mode: "closed" })}
        />
      ) : null}

      {policies.loading && !policies.data ? (
        <Loading />
      ) : policies.error ? (
        <Notice>{policies.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>
              No policies yet. Agents are reporting, but nothing is being
              evaluated on them.
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th className="num">Order</th>
                  <th>Name</th>
                  <th>Severity</th>
                  <th>State</th>
                  <th className="num">Version</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((policy) => (
                  <tr key={policy.ID}>
                    <td className="num">{policy.EvalOrder}</td>
                    <td>{policy.Name}</td>
                    <td className="muted">{policy.Severity}</td>
                    <td>
                      {policy.Enabled ? (
                        "enabled"
                      ) : (
                        <span className="muted">disabled</span>
                      )}
                    </td>
                    <td className="num">
                      {policy.CurrentVersion > 0
                        ? `v${policy.CurrentVersion}`
                        : "—"}
                    </td>
                    {isAdmin ? (
                      <td>
                        <div style={{ display: "flex", gap: 6 }}>
                          <button
                            className="button button-small"
                            onClick={() => openEdit(policy)}
                          >
                            Edit
                          </button>
                          <button
                            className="button button-small"
                            onClick={() => remove(policy)}
                          >
                            Delete
                          </button>
                        </div>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <p className="tile-note" style={{ marginTop: 16 }}>
        Enabling a policy does not change anything on an endpoint by itself —
        publish a bundle to distribute it. Agents refuse any bundle older than
        the one they hold.
      </p>
    </>
  );
}

/**
 * Recovers the guided form from a stored rule.
 *
 * Only conditions the form can express are read back. A policy written through
 * the API with a shape the form does not model still opens, but its unmodelled
 * clauses are not shown — so the editor deliberately warns rather than silently
 * rewriting the rule on save.
 */
function stateFromDetail(detail: {
  Name: string;
  Severity: string;
  EvalOrder: number;
  Enabled: boolean;
  document: {
    match: {
      all?: unknown[];
      channel?: string[];
      data?: {
        detector?: string;
        label?: string;
        min_count?: number;
        min_confidence?: number;
      };
    };
    action: { verdict: string; message?: string };
  };
}): EditorState {
  const state = emptyEditorState();
  state.name = detail.Name;
  state.severity = detail.Severity || "medium";
  state.evalOrder = detail.EvalOrder;
  state.enabled = detail.Enabled;
  state.verdict = detail.document.action?.verdict ?? "warn";
  state.message = detail.document.action?.message ?? "";

  const clauses = Array.isArray(detail.document.match?.all)
    ? (detail.document.match.all as Array<Record<string, unknown>>)
    : [detail.document.match as Record<string, unknown>];

  for (const clause of clauses) {
    if (Array.isArray(clause?.channel)) {
      state.channels = clause.channel as string[];
    }
    const data = clause?.data as
      | {
          detector?: string;
          label?: string;
          min_count?: number;
          min_confidence?: number;
        }
      | undefined;
    if (data?.detector) {
      state.detector = data.detector;
      if (data.min_count) state.minCount = data.min_count;
      if (data.min_confidence) state.minConfidence = data.min_confidence;
    }
    if (data?.label) {
      state.label = data.label;
    }
  }

  return state;
}
