import { useEffect, useState } from "react";
import { motion } from "motion/react";
import { ExternalLink, FileText, Megaphone } from "lucide-react";
import { api, type SessionInfo } from "../lib/api";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Notice, Switch } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { IconTile } from "@/components/ui/icon-tile";
import { StatusChip } from "@/components/ui/status-chip";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";

const MAX_TEXT = 1000;

const TITLE = "Employee notice";
const DESCRIPTION =
  "What DSS ONE records on this device: a plain-language page employees can open without a console account.";

const CARD = "rounded-lg border border-border bg-card p-5 shadow-sm";
const HELP = "mt-1 text-[12.5px] text-foreground-secondary";
const LABEL = "mb-1 block text-[13px] font-medium text-foreground";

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
  const stagger = useStaggerContainer();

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

  if (state.loading && !state.data)
    return (
      <div className="flex flex-col gap-5">
        <PageHeader title={TITLE} description={DESCRIPTION} />
        <BlockSkeleton label="Loading the employee notice" rows={6} size="lg" />
      </div>
    );
  if (state.error && !state.data)
    return (
      <div className="flex flex-col gap-5">
        <PageHeader title={TITLE} />
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="the employee notice"
            hint={state.error}
            onRetry={state.reload}
          />
        </div>
      </div>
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
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title={TITLE}
          description={DESCRIPTION}
          actions={
            <InfoTooltip text="Opens the notice employees see, in a new tab; until it is published, the address shows the generic DSS ONE notice.">
              <Button asChild intent="share" size="sm">
                <a href={n.url} target="_blank" rel="noopener noreferrer">
                  <ExternalLink aria-hidden="true" />
                  Open the notice
                </a>
              </Button>
            </InfoTooltip>
          }
        />
      </motion.div>

      <motion.div
        variants={StaggerChildVariants}
        className="grid items-start gap-5 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]"
      >
        <section aria-labelledby="notice-settings-title" className={CARD}>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              <IconTile tone="emerald">
                <Megaphone aria-hidden="true" />
              </IconTile>
              <div className="min-w-0">
                <h2
                  id="notice-settings-title"
                  className="text-[15px] font-semibold tracking-tight text-foreground"
                >
                  Your notice
                </h2>
                {n.updated_at ? (
                  <p className="text-[13px] text-foreground-secondary">
                    Last changed {relativeTime(n.updated_at)}
                    {n.updated_by_email ? ` by ${n.updated_by_email}` : ""}.
                  </p>
                ) : null}
              </div>
            </div>
            <StatusChip tone={n.published ? "success" : "neutral"}>
              {n.published ? "Published" : "Not published"}
            </StatusChip>
          </div>

          <div className="mt-5 flex flex-col gap-5">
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
              <label htmlFor="notice-contact" className={LABEL}>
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
                <div className={HELP}>{contactProblem}</div>
              ) : (
                <div className={HELP}>
                  Left empty, the notice says to ask the IT or security team.
                </div>
              )}
            </div>
            <div>
              <label htmlFor="notice-text" className={LABEL}>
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
              <div className={`${HELP} tabular-nums`}>
                {text.length} of {MAX_TEXT} characters. Shown under the
                standard text, never instead of it.
              </div>
            </div>
            {canEdit ? (
              <div>
                <Button
                  size="sm"
                  onClick={save}
                  disabled={saving || !dirty || contactProblem !== undefined}
                >
                  {saving ? "Saving…" : "Save"}
                </Button>
              </div>
            ) : null}
            {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
          </div>
        </section>

        <section aria-labelledby="notice-content-title" className={CARD}>
          <div className="flex items-start gap-3">
            <IconTile tone="sky">
              <FileText aria-hidden="true" />
            </IconTile>
            <h2
              id="notice-content-title"
              className="pt-1.5 text-[15px] font-semibold tracking-tight text-foreground"
            >
              What the notice says
            </h2>
          </div>
          <p className="mt-4 text-sm text-foreground">
            The notice lists what is recorded — policy events only: which
            policy, the kinds of data, a masked snippet, the channel and the
            destination — and what is never collected: screens, keystrokes,
            browsing history, location or the list of running programs. It
            states how long records are kept, from this workspace's retention
            settings, and whom to ask.
          </p>
          <p className="mt-3 text-[13px] text-foreground-secondary">
            Once published, the browser extension's block and warning panel
            links to it (after the next policy publish), and the agent install
            guide points to it. It shows this workspace's name and nothing
            about any person. Until it is published, its address shows the
            generic DSS ONE notice.
          </p>
          <div className="mt-4 rounded-[10px] border border-border bg-head px-3 py-2.5">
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
        </section>
      </motion.div>
    </motion.div>
  );
}
