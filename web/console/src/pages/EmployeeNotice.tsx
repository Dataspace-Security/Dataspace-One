import { useEffect, useState, type ReactNode } from "react";
import { motion } from "motion/react";
import { ExternalLink, FileText, Megaphone } from "lucide-react";
import { api, type SessionInfo } from "../lib/api";
import { dayLabel, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Notice, Switch } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { IconTile } from "@/components/ui/icon-tile";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusChip } from "@/components/ui/status-chip";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { looksLikeEmail } from "../lib/signup";
import { NoticeTranslations } from "../components/NoticeTranslations";
import { MonitoringExclusions } from "../components/MonitoringExclusions";
import { RecordsOfProcessing } from "../components/RecordsOfProcessing";
import { retentionExtrasApi } from "../lib/api-p8";
import {
  overrideState,
  privacyApi,
  type CoachingNote,
  type PrivacySettings,
} from "../lib/privacy";

const MAX_TEXT = 1000;

const TITLE = "Employee notice & privacy";
const DESCRIPTION =
  "The plain-language page employees open, and how much of a person the console shows in its lists.";

/**
 * Settings › Employee notice & privacy: the one home for everything that
 * tells a person what DSS ONE does with their data.
 *
 * The notice is the plain-language page an employee reads to learn what DSS
 * ONE records on their device, served without a console account at
 * /notice/<workspace>. Its content is shipped and fixed -- policy events
 * only, what is never collected, how long things are kept -- so the tenant
 * cannot make it claim less than the product does. What the tenant adds is
 * whom to contact and one short paragraph of its own.
 *
 * Below it, the privacy settings this page used to scatter across the
 * Settings home sheet: pseudonyms until a case is opened, and the coaching
 * wording a block or warn message links to. One page, one data source, so
 * the two cannot drift.
 */
export function EmployeeNotice({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const stagger = useStaggerContainer();
  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader title={TITLE} description={DESCRIPTION} />
      </motion.div>
      <motion.div variants={StaggerChildVariants}>
        <EmployeeNoticeCard
          session={session}
          onUnauthenticated={onUnauthenticated}
        />
      </motion.div>
      <motion.div variants={StaggerChildVariants}>
        <PrivacySection session={session} />
      </motion.div>
      <motion.div variants={StaggerChildVariants}>
        <MonitoringExclusions
          canEdit={session.role === "owner" || session.role === "admin"}
        />
      </motion.div>
      <motion.div variants={StaggerChildVariants}>
        <RecordsOfProcessing />
      </motion.div>
    </motion.div>
  );
}

/**
 * Employee privacy: pseudonyms until a case is opened, and the coaching
 * notes a block or warn message links to (what the Settings home's sheet
 * showed; moved here so the employee-facing settings live with the notice).
 *
 * Owners switch pseudonyms (turning them off shows every analyst every
 * name); owners and administrators switch coaching and reword notes. Both
 * coaching changes reach devices with the next policy publish, because they
 * travel in the signed bundle.
 */
export function PrivacySection({ session }: { session: SessionInfo }) {
  const settings = useAsync(() => privacyApi.settings(), []);
  // As the Settings sheet's card: both reads run once on mount; a saved
  // change reloads them itself (the card's own reloads), so no effect loop.
  const catalogue = useAsync(() => privacyApi.coaching(), []);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | undefined>();
  const [editing, setEditing] = useState<string | undefined>();

  const isOwner = session.role === "owner";
  const canEdit = isOwner || session.role === "admin";
  const s = settings.data;

  const change = async (
    patch: Partial<
      Pick<
        PrivacySettings,
        | "coaching_enabled"
        | "pseudonymise_users"
        | "reveal_requires_approval"
        | "reveal_window_hours"
      >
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
    <section
      aria-labelledby="employee-privacy-title"
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      <div className="mb-3.5 flex flex-wrap items-center gap-3">
        <IconTile tone="violet">
          <Mask aria-hidden="true" />
        </IconTile>
        <div className="min-w-0 flex-1">
          <h2
            id="employee-privacy-title"
            className="text-[15px] font-semibold tracking-tight text-foreground"
          >
            Employee privacy
          </h2>
          <p className="text-[13px] text-foreground-secondary">
            DSS ONE records policy events, not people. These settings decide how
            much of a person the console shows, and what the people your
            policies stop are told.
          </p>
        </div>
      </div>
      {s ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <div>
            <Switch
              checked={s.pseudonymise_users}
              disabled={busy || !isOwner || !s.pseudonyms_available}
              onChange={(checked) =>
                void change(
                  { pseudonymise_users: checked },
                  checked
                    ? s.reveal_requires_approval
                      ? "Lists now show pseudonyms. A name appears only when one member asks and another approves, and both are recorded in the audit log."
                      : "Lists now show pseudonyms. A name appears when someone opens or assigns the case, and that is recorded in the audit log."
                    : "Lists show recorded user names again.",
                )
              }
              label="Show pseudonyms until a case is opened"
            />
            <p className="mt-1.5 text-[12px] text-foreground-secondary">
              {s.pseudonyms_available
                ? "Lists, exports, the SIEM feed, webhooks and notifications show “User 7F3A2C” in place of the person."
                : "Needs a key-encryption key on this deployment, which seals the pseudonym key."}
              {s.may_identify &&
              s.pseudonymise_users &&
              !s.reveal_requires_approval
                ? " Your role sees real names regardless."
                : ""}
            </p>
            <div className="mt-3">
              <Switch
                checked={s.reveal_requires_approval}
                disabled={busy || !isOwner || !s.pseudonymise_users}
                onChange={(checked) =>
                  void change(
                    { reveal_requires_approval: checked },
                    checked
                      ? "A name is now shown only when one member asks and a different member approves."
                      : "Opening or assigning a case now shows its name. Each reveal is still audited.",
                  )
                }
                label="Revealing a name needs a second person"
                title={
                  isOwner
                    ? undefined
                    : "Only an owner can change who may reveal a name"
                }
              />
              <p className="mt-1.5 text-[12px] text-foreground-secondary">
                One member asks, saying why; a different member approves. The
                name is then shown for the window below, and both acts are in
                the audit log. Not even an owner sees names without it.
              </p>
              <div className="mt-2 flex items-center gap-2 text-[12.5px] text-foreground-secondary">
                <span>Show an approved name for</span>
                <Select
                  value={String(s.reveal_window_hours)}
                  disabled={busy || !isOwner || !s.reveal_requires_approval}
                  onValueChange={(v) =>
                    void change(
                      { reveal_window_hours: Number(v) },
                      "Saved. New approvals use the new window.",
                    )
                  }
                >
                  <SelectTrigger aria-label="Reveal window" size="sm">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Array.from(
                      new Set([1, 4, 8, 24, 72, 168, s.reveal_window_hours]),
                    )
                      .sort((a, b) => a - b)
                      .map((h) => (
                        <SelectItem key={h} value={String(h)}>
                          {h < 24
                            ? `${h} hour${h === 1 ? "" : "s"}`
                            : `${h / 24} day${h === 24 ? "" : "s"}`}
                        </SelectItem>
                      ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>
          <div>
            <Switch
              checked={s.coaching_enabled}
              disabled={busy || !canEdit}
              onChange={(checked) =>
                void change(
                  { coaching_enabled: checked },
                  "Saved. Devices pick this up with the next policy publish.",
                )
              }
              label="Link block and warn messages to a short coaching note"
              title={
                canEdit
                  ? undefined
                  : "Only an owner or administrator can change this"
              }
            />
            <p className="mt-1.5 text-[12px] text-foreground-secondary">
              Two or three sentences in English and Hindi on why the data
              matters and what to do instead. The note is shown on the device;
              nobody is told who read it.
            </p>
          </div>
        </div>
      ) : null}

      {s?.coaching_enabled && catalogue.data ? (
        <ul className="m-0 mt-4 list-none border-t border-border p-0">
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
        <p className="mt-2 text-[12px] text-foreground-secondary" role="status">
          {message}
        </p>
      ) : null}
    </section>
  );
}

/** The mockup's mask glyph: a square with a circle cut in it. */
function Mask({ size = 20 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M4 6a2 2 0 0 1 2 -2h12a2 2 0 0 1 2 2v12a2 2 0 0 1 -2 2h-12a2 2 0 0 1 -2 -2z" />
      <path d="M8 12a4 4 0 1 0 8 0a4 4 0 1 0 -8 0" />
    </svg>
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
    <div className="border-b border-border py-3 text-[13px] last:border-b-0">
      <strong>
        {note.en.title} · <span lang="hi">{note.hi.title}</span>
      </strong>
      <div className="text-[12px] text-foreground-secondary">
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
            <Button
              variant="outline"
              size="sm"
              type="button"
              onClick={onToggle}
              aria-expanded={open}
            >
              {open ? "Close" : "Reword"}
            </Button>
          </>
        ) : null}
      </div>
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
          <span className="text-[12px] text-foreground-secondary">
            Leave a language empty to keep the shipped text, shown greyed.
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            <Button
              variant="outline"
              size="sm"
              type="button"
              disabled={busy}
              onClick={() => void save(en.trim(), hi.trim())}
            >
              Save
            </Button>
            {state !== "default" ? (
              <Button
                variant="outline"
                size="sm"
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
              <span
                className="text-[12px] text-foreground-secondary"
                role="alert"
              >
                {error}
              </span>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}

/**
 * The notice's settings card, in the retention mockup's "Employee notice"
 * frame: the form on the left (Published, contact, the tenant's paragraph,
 * Save), what the shipped notice says and its public address on the right.
 * It is the whole of the Employee notice page, and the same card closes the
 * Data retention page.
 */
export function EmployeeNoticeCard({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const state = useAsync(() => api.notice(), [], { onUnauthenticated });
  // gaps-p8 (GC10): every published version, newest first. The card stands
  // without it.
  const versions = useAsync(
    () => retentionExtrasApi.noticeVersions(),
    [state.data],
  );
  const latest = versions.data?.[0];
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

  const n = state.data;

  const head = (
    <div className="mb-3.5 flex flex-wrap items-center gap-3">
      <IconTile tone="emerald">
        <Megaphone aria-hidden="true" />
      </IconTile>
      <div className="min-w-0 flex-1">
        <h2
          id="employee-notice-title"
          className="text-[15px] font-semibold tracking-tight text-foreground"
        >
          {TITLE}
        </h2>
        <p className="text-[13px] text-foreground-secondary">
          The plain-language page employees open to see what DSS ONE records on
          their device.
          {latest ? (
            <span data-testid="notice-version">
              {" "}
              {/* Unpublished, v2 is the last version employees saw, not
                  what they see now. */}
              {n && !n.published ? "Last published: " : ""}v{latest.version} ·{" "}
              {n && !n.published ? "" : "published "}
              {dayLabel(latest.published_at)}.
            </span>
          ) : null}
        </p>
      </div>
      {n ? (
        <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
          <StatusChip tone={n.published ? "success" : "neutral"}>
            {n.published ? "Published" : "Not published"}
          </StatusChip>
          <InfoTooltip text="Opens the notice employees see, in a new tab; until it is published, the address shows the generic DSS ONE notice.">
            <Button asChild intent="share" size="sm">
              <a href={n.url} target="_blank" rel="noopener noreferrer">
                <ExternalLink aria-hidden="true" />
                Open the notice
              </a>
            </Button>
          </InfoTooltip>
        </div>
      ) : null}
    </div>
  );

  const frame = (body: ReactNode) => (
    <section
      aria-labelledby="employee-notice-title"
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      {head}
      {body}
    </section>
  );

  if (state.loading && !n)
    return frame(
      <div role="status" className="flex flex-col gap-3">
        <span className="sr-only">Loading the employee notice</span>
        {Array.from({ length: 5 }).map((_, i) => (
          <Skeleton
            key={i}
            aria-hidden="true"
            className="h-4 w-full rounded bg-muted"
          />
        ))}
      </div>,
    );
  if (state.error && !n)
    return frame(
      <ErrorState
        what="the employee notice"
        hint={state.error}
        onRetry={state.reload}
      />,
    );
  if (!n) return null;

  const dirty =
    published !== n.published ||
    contact.trim() !== n.contact_email ||
    text !== n.extra_text;
  // Saving while published with a text or contact that differs from the
  // newest version publishes a new one (the server numbers it).
  const publishesVersion =
    published &&
    (!latest ||
      latest.contact_email !== contact.trim() ||
      latest.extra_text !== text) &&
    versions.data !== undefined;
  const contactProblem =
    // The same check Ticketing's contact field uses: a dot in the domain.
    contact.trim() && !looksLikeEmail(contact)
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

  return frame(
    <>
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
        <div className="flex min-w-0 flex-col gap-4">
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
          <div>
            <label
              htmlFor="notice-contact"
              className="mb-1.5 block text-[12.5px] text-foreground-secondary"
            >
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
              aria-invalid={contactProblem ? true : undefined}
              aria-describedby="notice-contact-help"
            />
            <div
              id="notice-contact-help"
              className="mt-1 text-[12px] text-foreground-secondary"
            >
              {contactProblem ??
                "Left empty, the notice says to ask the IT or security team."}
            </div>
          </div>

          <div className="overflow-hidden rounded-[10px] border border-input focus-within:ring-2 focus-within:ring-ring">
            <div className="flex items-center gap-2 border-b border-border bg-head px-3 py-2">
              <label
                htmlFor="notice-text"
                className="text-[12.5px] font-medium text-foreground"
              >
                A short paragraph of your own (optional)
              </label>
            </div>
            <Textarea
              id="notice-text"
              rows={4}
              value={text}
              disabled={!canEdit}
              maxLength={MAX_TEXT}
              onChange={(e) => setText(e.target.value)}
              className="min-h-[150px] resize-y rounded-none border-0 bg-card px-3.5 py-3 text-[13.5px] leading-relaxed shadow-none focus-visible:ring-0"
            />
            <div className="flex flex-wrap justify-between gap-x-4 gap-y-1 border-t border-border bg-head px-3 py-1.5 text-[12px] text-foreground-secondary">
              <span className="tabular-nums">
                {text.length} of {MAX_TEXT} characters. Shown under the standard
                text, never instead of it.
              </span>
              {n.updated_at ? (
                <span>
                  Last changed {relativeTime(n.updated_at)}
                  {n.updated_by_email ? ` by ${n.updated_by_email}` : ""}.
                </span>
              ) : null}
            </div>
          </div>

          {canEdit ? (
            <div className="flex flex-wrap items-center gap-2">
              <InfoTooltip
                text={
                  publishesVersion
                    ? "Publishes this text as a new numbered version; the public notice shows it at once and earlier versions stay in the history."
                    : "Saves these settings; the notice's version changes only when published text or contact changes."
                }
              >
                <Button
                  size="sm"
                  onClick={save}
                  disabled={saving || !dirty || contactProblem !== undefined}
                >
                  {saving
                    ? "Saving…"
                    : publishesVersion && dirty
                      ? `Publish v${(latest?.version ?? 0) + 1}`
                      : "Save"}
                </Button>
              </InfoTooltip>
            </div>
          ) : null}
          {versions.data && versions.data.length > 0 ? (
            <details className="rounded-[10px] border border-border text-[13px]">
              <summary className="cursor-pointer px-3 py-2 font-medium text-foreground">
                Version history ({versions.data.length})
              </summary>
              <ul
                aria-label="Notice versions"
                className="m-0 list-none border-t border-border p-0"
              >
                {versions.data.map((v) => (
                  <li
                    key={v.version}
                    className="flex flex-wrap gap-x-3 border-b border-border px-3 py-2 last:border-b-0"
                  >
                    <b className="font-medium tabular-nums text-foreground">
                      v{v.version}
                    </b>
                    <span className="text-foreground-secondary tabular-nums">
                      {new Date(v.published_at).toLocaleString(undefined, {
                        day: "numeric",
                        month: "short",
                        year: "numeric",
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </span>
                    {v.published_by_email ? (
                      <span className="text-foreground-secondary">
                        by {v.published_by_email}
                      </span>
                    ) : null}
                    <span
                      className="basis-full truncate text-[12.5px] text-foreground-secondary"
                      title={v.extra_text}
                    >
                      {v.extra_text
                        ? `“${v.extra_text}”`
                        : "Standard text only"}
                      {v.contact_email ? ` · contact ${v.contact_email}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
          {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
        </div>

        <div className="flex min-w-0 flex-col gap-2.5 rounded-[14px] bg-muted p-[18px]">
          <span className="flex items-center gap-1.5 text-[12px] text-foreground-secondary">
            <FileText aria-hidden="true" className="size-3.5" />
            What the notice says
          </span>
          <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
            <div className="px-3.5 py-3.5 text-[13px] leading-[1.55] text-foreground">
              <p>
                The notice lists what is recorded — policy events only: which
                policy, the kinds of data, a masked snippet, the channel and the
                destination — and what is never collected: screens, keystrokes,
                browsing history, location or the list of running programs. It
                states how long records are kept, from this workspace's
                retention settings, and whom to ask.
              </p>
            </div>
            <div className="border-t border-border px-3.5 py-2.5">
              <div className="text-[12px] text-foreground-secondary">
                Public address
              </div>
              <a
                href={n.url}
                target="_blank"
                rel="noopener noreferrer"
                className="font-mono text-[12.5px] break-all text-link underline-offset-4 hover:underline"
              >
                {n.url}
              </a>
            </div>
          </div>
          <span className="text-[12px] leading-[1.5] text-foreground-secondary">
            Once published, the browser extension's block and warning panel
            links to it (after the next policy publish), and the agent install
            guide points to it. It shows this workspace's name and nothing about
            any person. Until it is published, its address shows the generic DSS
            ONE notice.
          </span>
        </div>
      </div>
      <NoticeTranslations canEdit={canEdit} />
    </>,
  );
}
