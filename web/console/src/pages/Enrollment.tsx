import { useState, type FormEvent } from "react";
import {
  api,
  type CreatedToken,
  type DeviceGroup,
  type SessionInfo,
} from "../lib/api";
import {
  absoluteTime,
  enrolmentUnavailable,
  installCommands,
  oneLineInstallCommands,
  relativeTime,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, PageHead } from "../components/ui";

export function Enrollment({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const tokens = useAsync(() => api.enrollmentTokens(), [], {
    onUnauthenticated,
  });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const [created, setCreated] = useState<CreatedToken | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  // The token whose Revoke has been clicked once. Revoking cannot be undone
  // and was a single click; the second one, on the same button, confirms.
  const [confirmRevoke, setConfirmRevoke] = useState<string | undefined>();
  const [newGroupName, setNewGroupName] = useState("");
  const [groupID, setGroupID] = useState("");
  const [creatingGroup, setCreatingGroup] = useState(false);

  const isAdmin = session.role === "owner" || session.role === "admin";
  const groupName = (id?: string) =>
    (groups.data ?? []).find((g) => g.ID === id)?.Name;

  const addGroup = async () => {
    const name = newGroupName.trim();
    if (!name) return;
    setCreatingGroup(true);
    setError(undefined);
    try {
      const group = await api.createDeviceGroup(name);
      setNewGroupName("");
      setGroupID(group.ID);
      groups.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create group");
    } finally {
      setCreatingGroup(false);
    }
  };

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;

    // Hold the element, not the event. React clears currentTarget once the
    // handler returns, so reaching for it after an await gives null -- which
    // threw and surfaced as a failure notice on a request that had actually
    // succeeded.
    const element = event.currentTarget;
    const form = new FormData(element);

    setBusy(true);
    setError(undefined);
    try {
      const token = await api.createEnrollmentToken({
        label: String(form.get("label") ?? "").trim(),
        max_uses: Number(form.get("max_uses") ?? 0),
        expires_in_days: Number(form.get("expires_in_days") ?? 7),
        device_group_id: groupID || undefined,
      });
      setCreated(token);
      tokens.reload();
      element.reset();
      setGroupID("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create token");
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (id: string) => {
    setError(undefined);
    try {
      await api.revokeEnrollmentToken(id);
      tokens.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not revoke token");
    }
  };

  const rows = tokens.data ?? [];

  return (
    <>
      <PageHead
        title="Enrollment"
        subtitle="Tokens an installer presents to enrol a device. Shown once, then only ever as a hash."
      />

      {error ? <Notice>{error}</Notice> : null}

      {created ? (
        <NewToken
          token={created}
          groupName={groupName(created.device_group_id)}
        />
      ) : null}

      {isAdmin ? (
        <form className="card" style={{ marginBottom: 20 }} onSubmit={create}>
          <h2 className="card-title">New token</h2>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "2fr 1fr 1fr auto",
              gap: 12,
              alignItems: "end",
            }}
          >
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="label">Label</label>
              <input
                id="label"
                name="label"
                className="input"
                placeholder="Finance laptops"
                required
                // Not only "required": a label of spaces passes that and is
                // stored as a name nobody can see.
                pattern=".*\S.*"
                title="A name for this token, up to 80 characters"
                maxLength={80}
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="max_uses">Max uses</label>
              <input
                id="max_uses"
                name="max_uses"
                className="input"
                type="number"
                min={0}
                max={1000000}
                // Required: an emptied field reads as 0 to the server, and 0
                // means no limit -- an unlimited token nobody asked for.
                required
                title="How many endpoints may enrol with this token; 0 for no limit"
                defaultValue={50}
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="expires_in_days">Expires in (days)</label>
              <input
                id="expires_in_days"
                name="expires_in_days"
                className="input"
                type="number"
                min={1}
                max={90}
                required
                defaultValue={7}
              />
            </div>
            <button
              className="button button-primary"
              type="submit"
              disabled={busy}
            >
              {busy ? "Creating…" : "Create"}
            </button>
          </div>
          <p className="tile-note">
            Zero max uses means unlimited, for golden images. Prefer a finite
            cap — a token is a bearer credential that ends up in imaging
            scripts.
          </p>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "2fr 2fr auto",
              gap: 12,
              alignItems: "end",
              marginTop: 4,
            }}
          >
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="device-group">Device group (optional)</label>
              <select
                id="device-group"
                className="input"
                value={groupID}
                onChange={(e) => setGroupID(e.target.value)}
              >
                <option value="">Tenant-wide (no group)</option>
                {(groups.data ?? []).map((g: DeviceGroup) => (
                  <option key={g.ID} value={g.ID}>
                    {g.Name}
                  </option>
                ))}
              </select>
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="new-group">Or make a new group</label>
              <input
                id="new-group"
                className="input"
                placeholder="branch-laptops"
                value={newGroupName}
                onChange={(e) => setNewGroupName(e.target.value)}
              />
            </div>
            <button
              type="button"
              className="button button-small"
              onClick={addGroup}
              disabled={creatingGroup || !newGroupName.trim()}
            >
              {creatingGroup ? "Adding…" : "Add group"}
            </button>
          </div>
          <p className="tile-note">
            A device's group is decided once, at enrollment, by which token it
            used — there is no way to move an already-enrolled device into a
            different one. A grouped token also lets a bundle be published to
            just that group, from the Bundles page.
          </p>
        </form>
      ) : (
        <Notice tone="warning">
          Creating enrollment tokens requires an admin role. Minting one grants
          the ability to add endpoints to this tenant.
        </Notice>
      )}

      {tokens.loading && !tokens.data ? (
        <Loading />
      ) : tokens.error ? (
        <Notice>{tokens.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>No enrollment tokens.</EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Label</th>
                  <th>Group</th>
                  <th>Status</th>
                  <th className="num">Uses</th>
                  <th>Expires</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((token) => (
                  <tr key={token.id}>
                    {/* Wraps: tokens made before labels were capped can
                        carry one long enough to push every column after it
                        out of the card. */}
                    <td style={{ overflowWrap: "anywhere", maxWidth: 320 }}>
                      {token.label.trim() || (
                        <span className="muted">unlabelled</span>
                      )}
                    </td>
                    <td className="muted">
                      {groupName(token.device_group_id) ?? "tenant-wide"}
                    </td>
                    <td>
                      {token.revoked_at ? (
                        <span className="muted">revoked</span>
                      ) : token.usable ? (
                        "usable"
                      ) : (
                        <span className="muted">spent or expired</span>
                      )}
                    </td>
                    <td className="num">
                      {token.uses}
                      {token.max_uses > 0 ? ` / ${token.max_uses}` : " / ∞"}
                    </td>
                    <td
                      className="muted"
                      title={absoluteTime(token.expires_at)}
                    >
                      {relativeTime(token.expires_at)}
                    </td>
                    {isAdmin ? (
                      <td>
                        {token.revoked_at ? null : (
                          <button
                            className={
                              confirmRevoke === token.id
                                ? "button button-small button-danger"
                                : "button button-small"
                            }
                            onClick={() => {
                              if (confirmRevoke === token.id) {
                                setConfirmRevoke(undefined);
                                void revoke(token.id);
                              } else {
                                setConfirmRevoke(token.id);
                              }
                            }}
                            onBlur={() => setConfirmRevoke(undefined)}
                            title={
                              confirmRevoke === token.id
                                ? "Click again to revoke it for good"
                                : "Revoke this token; it cannot be un-revoked"
                            }
                          >
                            {confirmRevoke === token.id
                              ? "Confirm revoke"
                              : "Revoke"}
                          </button>
                        )}
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </>
  );
}

/**
 * The one moment the token exists.
 *
 * It is shown once and stored only as a hash, so this is also the only moment a
 * ready-to-run install command can be assembled. The page used to print
 * `dssone-agent enroll -server <url> -token <token>` directly beneath the secret it
 * was about to forget, leaving the administrator to paste one into the other by
 * hand — on the screen whose own heading says the value will not come back.
 *
 * `install`, not `enroll`: enrolling leaves a machine that stops reporting at the
 * next reboot, because nothing registered a service.
 */
function NewToken({
  token,
  groupName,
}: {
  token: CreatedToken;
  groupName?: string;
}) {
  const commands = [
    ...oneLineInstallCommands(token),
    ...installCommands(token),
  ];
  const unavailable = enrolmentUnavailable(token);

  return (
    <Notice tone="success">
      <strong>Copy this now — it will not be shown again.</strong>
      <div className="secret">{token.token}</div>

      {unavailable ? (
        <div className="tile-note" style={{ marginTop: 10 }}>
          {unavailable}
        </div>
      ) : (
        <div className="tile-note" style={{ marginTop: 10 }}>
          Run one of these on the endpoint. It enrols the machine, registers the
          agent as a service, and starts it
          {groupName ? (
            <>
              , into the <strong>{groupName}</strong> device group
            </>
          ) : (
            ""
          )}
          .
        </div>
      )}

      {commands.map((c) => (
        <div key={c.platform} style={{ marginTop: 8 }}>
          <div className="tile-note" style={{ margin: 0 }}>
            {c.platform}
          </div>
          <div className="secret command">{c.command}</div>
        </div>
      ))}
    </Notice>
  );
}
