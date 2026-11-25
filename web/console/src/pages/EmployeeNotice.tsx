import { useEffect, useState } from "react";
import { api, type SessionInfo } from "../lib/api";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Loading, LoadError, Notice, PageHead, Switch } from "../components/ui";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

const MAX_TEXT = 1000;

/**
 * Settings › Employee notice: the plain-language page an employee reads to
 * learn what DSS ONE records on their device, served without a console
 * account at /notice/<workspace>.
 *
 * The page's content is shipped and fixed -- policy events only, what is
 * never collected, how long things are kept -- so the tenant cannot make it
 * claim less than the product does. What the tenant adds is whom to contact
 * and one short paragraph of its own.
 */
export function EmployeeNotice({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const state = useAsync(() => api.notice(), [], { onUnauthenticated });
  const canEdit = session.role === "owner" || session.role === "admin";

  const [published, setPublished] = useState(false);
  const [contact, setContact] = useState("");
  const [text, setText] = useState("");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

  useEffect(() => {
    if (!state.data) return;
    setPublished(state.data.published);
    setContact(state.data.contact_email);
    setText(state.data.extra_text);
  }, [state.data]);

  if (state.loading && !state.data) return <Loading />;
  if (state.error && !state.data)
    return (
      <>
        <PageHead title="Employee notice" />
        <LoadError message={state.error} onRetry={state.reload} />
      </>
    );
  const n = state.data;
  if (!n) return null;

  const dirty =
    published !== n.published ||
    contact.trim() !== n.contact_email ||
    text !== n.extra_text;
  const contactProblem =
    contact.trim() && !/^[^@\s]+@[^@\s]+$/.test(contact.trim())
      ? "That is not an email address."
      : undefined;

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      await api.setNotice({
        published,
        contact_email: contact.trim(),
        extra_text: text,
      });
      setNote({
        tone: "success",
        text: published
          ? "Saved. The notice is public; the extension links to it after the next policy publish."
          : "Saved. The notice is not published.",
      });
      state.reload();
    } catch (err) {
      setNote({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <PageHead
        title="Employee notice"
        subtitle="What DSS ONE records on this device: a plain-language page employees can open without a console account."
      />
      <div className="card" style={{ marginBottom: 20 }}>
        <p style={{ marginTop: 0 }}>
          The notice lists what is recorded — policy events only: which policy,
          the kinds of data, a masked snippet, the channel and the destination —
          and what is never collected: screens, keystrokes, browsing history,
          location or the list of running programs. It states how long records
          are kept, from this workspace's retention settings, and whom to ask.
        </p>
        <p className="tile-note">
          Once published, the browser extension's block and warning panel links
          to it (after the next policy publish), and the agent install guide
          points to it. It shows this workspace's name and nothing about any
          person. Until it is published, its address shows the generic DSS ONE
          notice.
        </p>
        <p>
          <a href={n.url} target="_blank" rel="noopener noreferrer">
            Open the notice
          </a>{" "}
          <span className="tile-note">{n.url}</span>
        </p>
        {n.updated_at ? (
          <p className="tile-note">
            Last changed {relativeTime(n.updated_at)}
            {n.updated_by_email ? ` by ${n.updated_by_email}` : ""}.
          </p>
        ) : null}

        <Switch
          checked={published}
          onChange={setPublished}
          disabled={!canEdit}
          label="Published"
          title={
            canEdit
              ? undefined
              : "Only an owner or administrator can change this"
          }
        />
        <div className="field">
          <label htmlFor="notice-contact">
            Contact email for questions about your data
          </label>
          <Input
            id="notice-contact"
            type="email"
            value={contact}
            disabled={!canEdit}
            maxLength={320}
            placeholder="privacy@bank.example"
            onChange={(e) => setContact(e.target.value)}
          />
          {contactProblem ? (
            <div className="tile-note" style={{ margin: "4px 0 0" }}>
              {contactProblem}
            </div>
          ) : (
            <div className="tile-note" style={{ margin: "4px 0 0" }}>
              Left empty, the notice says to ask the IT or security team.
            </div>
          )}
        </div>
        <div className="field">
          <label htmlFor="notice-text">
            A short paragraph of your own (optional)
          </label>
          <Textarea
            id="notice-text"
            rows={4}
            value={text}
            disabled={!canEdit}
            maxLength={MAX_TEXT}
            onChange={(e) => setText(e.target.value)}
          />
          <div className="tile-note" style={{ margin: "4px 0 0" }}>
            {text.length} of {MAX_TEXT} characters. Shown under the standard
            text, never instead of it.
          </div>
        </div>
        {canEdit ? (
          <p>
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={save}
              disabled={saving || !dirty || contactProblem !== undefined}
            >
              {saving ? "Saving…" : "Save"}
            </button>
          </p>
        ) : null}
        {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
      </div>
    </>
  );
}
