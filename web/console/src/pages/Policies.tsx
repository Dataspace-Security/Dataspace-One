import { Fragment, useState } from "react";
import { api, policyApi, type Policy, type SessionInfo } from "../lib/api";
import { absoluteTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";
import {
  PolicyEditor,
  editorCanRepresent,
  emptyEditorState,
  stateFromDetail,
  type EditorState,
} from "./PolicyEditor";

/**
 * Every version a policy has ever published, newest first.
 *
 * GET /api/v1/policies/{id}/versions has returned this since PublishVersion
 * itself shipped -- every create and every update writes an immutable
 * version -- but nothing in the console read it back: the table showed only
 * the current version number, with no way to see what an earlier one said.
 * That is the fact an incident's own record cites ("this fired under policy
 * version 4") and the one worth checking before assuming a past incident
 * matches the rule in force today.
 *
 * A sub-component, not inline state on Policies itself, the same reason
 * Incidents.tsx's IncidentRow owns its own ticket-filing state: the fetch
 * belongs to whichever row is expanded, not to the page.
 */
function PolicyVersionHistory({
  policyId,
  onUnauthenticated,
}: {
  policyId: string;
  onUnauthenticated: () => void;
}) {
  const versions = useAsync(() => policyApi.versions(policyId), [policyId], {
    onUnauthenticated,
  });

  if (versions.loading && !versions.data) return <Loading />;
  if (versions.error) return <Notice>{versions.error}</Notice>;

  const rows = versions.data ?? [];
  if (rows.length === 0) {
    return (
      <p className="tile-note">
        No versions published yet -- this policy was created but never saved
        with a rule.
      </p>
    );
  }

  return (
    <div>
      {rows.map((v) => (
        <details key={v.version} className="rule-json">
          <summary>
            v{v.version} — published {absoluteTime(v.created_at)}
          </summary>
          <pre>{JSON.stringify(v.document, null, 2)}</pre>
        </details>
      ))}
    </div>
  );
}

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
  const [historyFor, setHistoryFor] = useState<string | undefined>();

  const isAdmin = session.role === "owner" || session.role === "admin";

  const openEdit = async (policy: Policy) => {
    setError(undefined);
    try {
      const detail = await policyApi.get(policy.ID);
      // Refused rather than opened. This form rebuilds the rule from its own
      // fields, so a clause it cannot show is a clause it would delete on save
      // — and the administrator would be told nothing. Refusing is the wrong
      // kind of inconvenient and silent rewriting is the wrong kind of
      // dangerous, and only one of those a bank finds out about.
      if (!editorCanRepresent(detail)) {
        setError(
          `"${detail.Name}" uses conditions this editor cannot show. Saving it here ` +
            `would drop them and publish a rule that matches different traffic — ` +
            `usually more of it, since dropping a condition removes a restriction. ` +
            `Edit it through the API, or use Disable if you need it to stop firing now.`,
        );
        return;
      }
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

  // Deliberately not routed through the editor. Disabling a rule is the thing
  // somebody does while work has stopped across a branch network, and it must
  // not be able to change what the rule matches.
  const setEnabled = async (policy: Policy, enabled: boolean) => {
    setError(undefined);
    try {
      await policyApi.setEnabled(policy.ID, enabled);
      policies.reload();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Could not ${enabled ? "enable" : "disable"} the policy`,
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
                  <Fragment key={policy.ID}>
                    <tr>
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
                        {policy.CurrentVersion > 0 ? (
                          <button
                            className="button button-small"
                            onClick={() =>
                              setHistoryFor(
                                historyFor === policy.ID
                                  ? undefined
                                  : policy.ID,
                              )
                            }
                            title="Show every version this policy has published."
                          >
                            v{policy.CurrentVersion}
                          </button>
                        ) : (
                          "—"
                        )}
                      </td>
                      {isAdmin ? (
                        <td>
                          <div style={{ display: "flex", gap: 6 }}>
                            <button
                              className="button button-small"
                              onClick={() =>
                                setEnabled(policy, !policy.Enabled)
                              }
                              title={
                                policy.Enabled
                                  ? "Stop this rule firing. The rule text is not changed and no new version is published."
                                  : "Include this rule in the next published bundle."
                              }
                            >
                              {policy.Enabled ? "Disable" : "Enable"}
                            </button>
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
                    {historyFor === policy.ID ? (
                      <tr>
                        <td
                          colSpan={isAdmin ? 6 : 5}
                          style={{ background: "var(--wash)" }}
                        >
                          <PolicyVersionHistory
                            policyId={policy.ID}
                            onUnauthenticated={onUnauthenticated}
                          />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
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
