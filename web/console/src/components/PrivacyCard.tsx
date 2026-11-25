import { useState } from "react";
import {
  overrideState,
  privacyApi,
  type CoachingNote,
  type PrivacySettings,
} from "../lib/privacy";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Card } from "@/components/ui/card";

/**
 * Employee privacy: pseudonyms until a case is opened, and the coaching
 * notes a block or warn message links to.
 *
 * Owners switch pseudonyms (turning them off shows every analyst every
 * name); owners and administrators switch coaching and reword notes. Both
 * coaching changes reach devices with the next policy publish, because they
 * travel in the signed bundle.
 */
export function PrivacyCard({ role }: { role: string }) {
  const settings = useAsync(() => privacyApi.settings(), []);
  const catalogue = useAsync(() => privacyApi.coaching(), []);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | undefined>();
  const [editing, setEditing] = useState<string | undefined>();

  const isOwner = role === "owner";
  const canEdit = isOwner || role === "admin";
  const s = settings.data;

  const change = async (
    patch: Partial<
      Pick<PrivacySettings, "coaching_enabled" | "pseudonymise_users">
    >,
    done: string,
  ) => {
    setBusy(true);
    setMessage(undefined);
    try {
      await privacyApi.setSettings(patch);
      settings.reload();
      catalogue.reload();
      setMessage(done);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="card settings-group">
      <h2 className="card-title">Employee privacy</h2>
      <p className="text-xs text-muted-foreground mt-1.5">
        DSS ONE records policy events, not people. These settings decide how
        much of a person the console shows, and what the people your policies
        stop are told.
      </p>
      {s ? (
        <>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={s.pseudonymise_users}
              disabled={busy || !isOwner || !s.pseudonyms_available}
              onChange={(e) =>
                void change(
                  { pseudonymise_users: e.target.checked },
                  e.target.checked
                    ? "Lists now show pseudonyms. A name appears when someone opens or assigns the case, and that is recorded in the audit log."
                    : "Lists show recorded user names again.",
                )
              }
            />
            Show pseudonyms until a case is opened
          </label>
          <p className="text-xs text-muted-foreground mt-1.5">
            {s.pseudonyms_available
              ? "Lists, exports, the SIEM feed, webhooks and notifications show “User 7F3A2C” in place of the person. Opening or assigning a case shows its name and is audited as a reveal."
              : "Needs a key-encryption key on this deployment, which seals the pseudonym key."}
            {isOwner ? "" : " Only an owner can change this."}
            {s.may_identify && s.pseudonymise_users
              ? " Your role sees real names regardless."
              : ""}
          </p>

          <label className="checkbox">
            <input
              type="checkbox"
              checked={s.coaching_enabled}
              disabled={busy || !canEdit}
              onChange={(e) =>
                void change(
                  { coaching_enabled: e.target.checked },
                  "Saved. Devices pick this up with the next policy publish.",
                )
              }
            />
            Link block and warn messages to a short coaching note
          </label>
          <p className="text-xs text-muted-foreground mt-1.5">
            Two or three sentences in English and Hindi on why the data matters
            and what to do instead. The note is shown on the device; nobody is
            told who read it.
          </p>
        </>
      ) : null}

      {s?.coaching_enabled && catalogue.data ? (
        <ul className="settings-links">
          {catalogue.data.notes.map((note) => (
            <li key={note.topic}>
              <CoachingNoteRow
                note={note}
                maxChars={catalogue.data!.max_chars}
                canEdit={canEdit}
                open={editing === note.topic}
                onToggle={() =>
                  setEditing(editing === note.topic ? undefined : note.topic)
                }
                onSaved={(text) => {
                  catalogue.reload();
                  setMessage(text);
                  setEditing(undefined);
                }}
              />
            </li>
          ))}
        </ul>
      ) : null}

      {message ? (
        <p className="text-xs text-muted-foreground mt-1.5" role="status">
          {message}
        </p>
      ) : null}
    </Card>
  );
}

function CoachingNoteRow({
  note,
  maxChars,
  canEdit,
  open,
  onToggle,
  onSaved,
}: {
  note: CoachingNote;
  maxChars: number;
  canEdit: boolean;
  open: boolean;
  onToggle: () => void;
  onSaved: (message: string) => void;
}) {
  const [en, setEN] = useState(note.override?.text_en ?? "");
  const [hi, setHI] = useState(note.override?.text_hi ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const state = overrideState(note);

  const save = async (textEN: string, textHI: string) => {
    setBusy(true);
    setError(undefined);
    try {
      await privacyApi.setCoachingOverride(note.topic, textEN, textHI);
      onSaved(
        textEN || textHI
          ? "Saved. Devices pick up the new wording with the next policy publish."
          : "Back to the shipped wording from the next policy publish.",
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="settings-link-text" style={{ padding: "6px 0" }}>
      <strong>
        {note.en.title} · <span lang="hi">{note.hi.title}</span>
      </strong>
      <span className="muted">
        {state === "default"
          ? "Shipped wording"
          : state === "both"
            ? "Your wording in English and Hindi"
            : state === "english"
              ? "Your wording in English; shipped Hindi"
              : "Your wording in Hindi; shipped English"}
        {canEdit ? (
          <>
            {" · "}
            <Button variant="outline" size="sm"
              type="button"
              onClick={onToggle}
              aria-expanded={open}
            >
              {open ? "Close" : "Reword"}
            </Button>
          </>
        ) : null}
      </span>
      {open ? (
        <div style={{ display: "grid", gap: 6, marginTop: 6 }}>
          <Textarea
            rows={3}
            aria-label={`${note.en.title}: English text`}
            placeholder={note.en.text}
            maxLength={maxChars}
            value={en}
            onChange={(e) => setEN(e.target.value)}
          />
          <Textarea
            rows={3}
            lang="hi"
            aria-label={`${note.en.title}: Hindi text`}
            placeholder={note.hi.text}
            maxLength={maxChars}
            value={hi}
            onChange={(e) => setHI(e.target.value)}
          />
          <span className="text-xs text-muted-foreground mt-1.5">
            Leave a language empty to keep the shipped text, shown greyed.
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            <Button variant="outline" size="sm"
              type="button"
              disabled={busy}
              onClick={() => void save(en.trim(), hi.trim())}
            >
              Save
            </Button>
            {state !== "default" ? (
              <Button variant="outline" size="sm"
                type="button"
                disabled={busy}
                onClick={() => {
                  setEN("");
                  setHI("");
                  void save("", "");
                }}
              >
                Use shipped wording
              </Button>
            ) : null}
            {error ? (
              <span className="text-xs text-muted-foreground mt-1.5" role="alert">
                {error}
              </span>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}
