import { useEffect, useId, useState } from "react";
import { useLocation } from "react-router-dom";
import { ApiError } from "../lib/api";
import {
  prefillFromQuery,
  serviceRequestsApi,
  type NewServiceRequest,
  type ServiceRequest,
  type ServiceRequestKind,
} from "../lib/dlpFollowUp";
import {
  LANGUAGES as LANGUAGE_OPTIONS,
  dirOf,
  t,
  usePortalLang,
  type StringKey,
} from "../lib/i18n";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

/**
 * The self-service portal's requests (PRD 40): ask for USB access, an
 * exception to a DLP rule or software, and follow what happens to each.
 * In the portal's chosen language (lib/i18n.ts), laid out with logical
 * properties so a right-to-left language needs only its string table.
 *
 * The end-user prompt on the device deep-links here
 * (/my-requests?kind=…&policy=…&device=…&ref=…); what the link carries is
 * filled in and said so, and the person still writes their own reason.
 */

const KINDS: ServiceRequestKind[] = ["usb_access", "dlp_exception", "software"];
const DURATIONS = ["1d", "7d", "30d", "permanent"] as const;

const STATUS_TONE: Record<string, string> = {
  pending: "bg-tone-warning-bg text-tone-warning-fg",
  approved: "bg-tone-success-bg text-tone-success-fg",
  denied: "bg-tone-danger-bg text-tone-danger-fg",
  withdrawn: "bg-muted text-foreground",
};

export function MyRequests({
  onUnauthenticated,
}: {
  onUnauthenticated?: () => void;
}) {
  const lang = usePortalLang((s) => s.lang);
  const tr = (k: StringKey) => t(lang, k);
  const location = useLocation();
  const [prefill] = useState(() => prefillFromQuery(location.search));
  const fromPrompt = Object.keys(prefill).length > 0;
  const ids = useId();

  const [kind, setKind] = useState<ServiceRequestKind>(
    prefill.kind ?? "usb_access",
  );
  const [subject, setSubject] = useState(prefill.subject ?? "");
  const [justification, setJustification] = useState("");
  const [duration, setDuration] = useState<string>("7d");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{
    tone: "success" | "error";
    text: string;
  }>();
  const [requests, setRequests] = useState<ServiceRequest[] | undefined>();

  const load = () =>
    serviceRequestsApi
      .mine()
      .then((r) => setRequests(r.requests))
      .catch((err: unknown) => {
        if (err instanceof ApiError && err.status === 401)
          onUnauthenticated?.();
        setRequests([]);
      });

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setMessage(undefined);
    const body: NewServiceRequest = {
      ...prefill,
      kind,
      subject: subject.trim(),
      justification: justification.trim(),
      duration: kind === "software" ? "" : duration,
      language: lang,
    };
    try {
      await serviceRequestsApi.create(body);
      setSubject("");
      setJustification("");
      setMessage({ tone: "success", text: tr("msg.sent") });
      await load();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof ApiError ? err.message : tr("msg.error"),
      });
    } finally {
      setBusy(false);
    }
  };

  const withdraw = async (id: string) => {
    try {
      await serviceRequestsApi.withdraw(id);
      await load();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof ApiError ? err.message : tr("msg.error"),
      });
    }
  };

  const tooShort = justification.trim().length < 10 || subject.trim() === "";

  return (
    <div
      lang={lang}
      dir={dirOf(lang)}
      className="grid gap-6 text-start"
      data-testid="my-requests"
    >
      <section
        aria-labelledby={`${ids}-ask`}
        className="rounded-lg border border-border bg-card p-5"
      >
        <h1 id={`${ids}-ask`} className="text-xl font-semibold tracking-tight">
          {tr("req.heading")}
        </h1>
        <p className="mt-1 text-sm text-foreground-secondary">
          {tr("req.intro")}
        </p>
        {fromPrompt ? (
          <div className="mt-3">
            <Notice tone="info">{tr("req.fromPrompt")}</Notice>
          </div>
        ) : null}
        <form className="mt-4 grid gap-4" onSubmit={(e) => void submit(e)}>
          <fieldset className="grid gap-2">
            <legend className="mb-1 text-sm font-medium">
              {tr("kind.legend")}
            </legend>
            <div className="flex flex-wrap gap-3">
              {KINDS.map((k) => (
                <label key={k} className="flex items-center gap-2 text-sm">
                  <input
                    type="radio"
                    name={`${ids}-kind`}
                    value={k}
                    checked={kind === k}
                    onChange={() => setKind(k)}
                  />
                  {tr(`kind.${k}` as StringKey)}
                </label>
              ))}
            </div>
          </fieldset>
          <div className="grid gap-1">
            <label htmlFor={`${ids}-subject`} className="text-sm font-medium">
              {tr(`subject.${kind}` as StringKey)}
            </label>
            <Input
              id={`${ids}-subject`}
              value={subject}
              maxLength={200}
              required
              onChange={(e) => setSubject(e.target.value)}
            />
          </div>
          <div className="grid gap-1">
            <label htmlFor={`${ids}-why`} className="text-sm font-medium">
              {tr("field.justification")}
            </label>
            <Textarea
              id={`${ids}-why`}
              rows={3}
              maxLength={2000}
              required
              aria-describedby={`${ids}-why-hint`}
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
            />
            <p
              id={`${ids}-why-hint`}
              className="text-xs text-foreground-secondary"
            >
              {tr("field.justificationHint")}
            </p>
          </div>
          {kind !== "software" ? (
            <div className="grid gap-1">
              <label
                htmlFor={`${ids}-duration`}
                className="text-sm font-medium"
              >
                {tr("field.duration")}
              </label>
              <Select value={duration} onValueChange={setDuration}>
                <SelectTrigger id={`${ids}-duration`}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {DURATIONS.map((d) => (
                    <SelectItem key={d} value={d}>
                      {tr(`duration.${d}` as StringKey)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : null}
          <div role="status" aria-live="polite">
            {message ? (
              <Notice tone={message.tone}>{message.text}</Notice>
            ) : null}
          </div>
          <div>
            <Button type="submit" disabled={busy || tooShort}>
              {busy ? tr("action.sending") : tr("action.send")}
            </Button>
          </div>
        </form>
      </section>

      <section aria-labelledby={`${ids}-list`}>
        <h2 id={`${ids}-list`} className="mb-3 text-lg font-semibold">
          {tr("list.heading")}
        </h2>
        {requests === undefined ? null : requests.length === 0 ? (
          <p className="text-sm text-foreground-secondary">
            {tr("list.empty")}
          </p>
        ) : (
          <ul className="grid gap-3">
            {requests.map((r) => (
              <li
                key={r.id}
                className="rounded-lg border border-border bg-card p-4"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">
                    {tr(`kind.${r.kind}` as StringKey)}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_TONE[r.status] ?? ""}`}
                  >
                    {tr(`status.${r.status}` as StringKey)}
                  </span>
                  <time
                    className="ms-auto text-xs text-foreground-secondary"
                    dateTime={r.created_at}
                  >
                    {new Date(r.created_at).toLocaleDateString(lang)}
                  </time>
                </div>
                <p className="mt-1 text-sm break-words">{r.subject}</p>
                {r.decision_note ? (
                  <p className="mt-2 text-sm">
                    <span className="font-medium">{tr("list.note")}: </span>
                    {r.decision_note}
                  </p>
                ) : null}
                {r.status === "pending" ? (
                  <Button
                    variant="outline"
                    size="sm"
                    className="mt-3"
                    aria-label={`${tr("action.withdraw")}: ${r.subject}`}
                    onClick={() => void withdraw(r.id)}
                  >
                    {tr("action.withdraw")}
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

/** LanguagePicker is the portal's language menu, a plain labelled select. */
export function LanguagePicker({ className }: { className?: string }) {
  const { lang, setLang } = usePortalLang();
  const id = useId();
  return (
    <span className={className}>
      <label htmlFor={id} className="sr-only">
        {t(lang, "lang.label")}
      </label>
      <Select value={lang} onValueChange={setLang}>
        <SelectTrigger id={id} size="sm">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {LANGUAGE_OPTIONS.map((l) => (
            <SelectItem key={l.code} value={l.code} lang={l.code}>
              {l.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </span>
  );
}
