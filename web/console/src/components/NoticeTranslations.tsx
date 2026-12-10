import { useState } from "react";
import { Languages } from "lucide-react";
import { selfServiceApi, type NoticeTranslations as Data } from "../lib/api-p4";
import { dayLabel } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Notice } from "./ui";
import { InfoTooltip } from "./InfoTooltip";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

const MAX = 2000;

/**
 * The employee notice in other languages (GA18), as an administrator writes
 * it: nothing here translates. Each language's text appears on employees'
 * My activity page as a tab beside English, once the notice is published.
 */
export function NoticeTranslations({ canEdit }: { canEdit: boolean }) {
  const state = useAsync(() => selfServiceApi.noticeTranslations(), []);
  const [lang, setLang] = useState("hi");
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{
    tone: "success" | "error";
    text: string;
  }>();

  const data: Data | undefined = state.data;
  if (!data) {
    return state.error ? (
      <div className="mt-5 border-t border-border pt-4">
        <Notice>{state.error}</Notice>
      </div>
    ) : null;
  }

  const saved = data.translations.find((t) => t.lang === lang);
  const text = drafts[lang] ?? saved?.body ?? "";
  const dirty = text.trim() !== (saved?.body ?? "");
  const label = data.languages.find((l) => l.code === lang)?.label ?? lang;

  const save = async (body: string) => {
    setBusy(true);
    setNote(undefined);
    try {
      await selfServiceApi.setNoticeTranslation(lang, body.trim());
      setDrafts((d) => {
        const next = { ...d };
        delete next[lang];
        return next;
      });
      setNote({
        tone: "success",
        text: body.trim()
          ? `Saved the ${label} text.`
          : `Removed the ${label} text.`,
      });
      state.reload();
    } catch (err) {
      setNote({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mt-5 flex flex-col gap-3 border-t border-border pt-4">
      <div className="flex flex-wrap items-center gap-2">
        <Languages size={16} aria-hidden="true" className="text-primary" />
        <h3 className="m-0 text-[14px] font-semibold">Other languages</h3>
        <span className="text-[12.5px] text-foreground-secondary">
          {data.translations.length
            ? `Written in ${data.translations.map((t) => t.label).join(", ")}.`
            : "None written yet."}
        </span>
      </div>
      <p className="m-0 text-[13px] text-foreground-secondary">
        Write the notice in another language for employees who read it better
        than English. It appears as a tab beside English on their My activity
        page once the notice is published. Nothing is machine-translated: what
        you write is what they read.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <label
          htmlFor="notice-lang"
          className="text-[12.5px] text-foreground-secondary"
        >
          Language
        </label>
        <Select
          value={lang}
          onValueChange={(v) => {
            setLang(v);
            setNote(undefined);
          }}
        >
          <SelectTrigger
            id="notice-lang"
            size="sm"
            className="w-fit min-w-[160px]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {data.languages.map((l) => (
              <SelectItem key={l.code} value={l.code}>
                {l.label}
                {data.translations.some((t) => t.lang === l.code) ? " ✓" : ""}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <Textarea
        aria-label={`The notice in ${label}`}
        lang={lang}
        rows={5}
        maxLength={MAX}
        value={text}
        disabled={!canEdit}
        onChange={(e) => setDrafts((d) => ({ ...d, [lang]: e.target.value }))}
        placeholder="Leave a blank line between paragraphs."
      />
      <div className="flex flex-wrap items-center gap-3 text-[12px] text-foreground-secondary">
        <span className="tabular-nums">
          {text.length} of {MAX} characters
        </span>
        {saved?.updated_at ? (
          <span>
            Last changed {dayLabel(saved.updated_at, { time: true })}
            {saved.updated_by_email ? ` by ${saved.updated_by_email}` : ""}
          </span>
        ) : null}
        <span className="grow" />
        {canEdit ? (
          <>
            {saved ? (
              <InfoTooltip
                text={`Removes the ${label} text; employees then see the notice in English only.`}
              >
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => void save("")}
                >
                  Remove
                </Button>
              </InfoTooltip>
            ) : null}
            <InfoTooltip
              text={`Saves the ${label} text employees will see on My activity.`}
            >
              <Button
                size="sm"
                disabled={busy || !dirty || !text.trim()}
                onClick={() => void save(text)}
              >
                {busy ? "Saving…" : "Save"}
              </Button>
            </InfoTooltip>
          </>
        ) : null}
      </div>
      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
    </div>
  );
}
