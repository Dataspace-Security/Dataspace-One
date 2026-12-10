import { useEffect, useState } from "react";
import { ApiError, request } from "../lib/api";
import { Notice } from "./ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

/**
 * Settings › Support bundle (PRD 36, 46). An owner prepares a diagnostic
 * archive for the vendor's support team: chooses the sections, reads and
 * agrees to the consent statement, and downloads the redacted zip to send
 * themselves. Nothing is sent anywhere by the console or the server.
 *
 * Owners only, as the API is. The card is absent when the operator has turned
 * the support_bundles flag off for this workspace (the API answers 404).
 */

export interface BundleSection {
  name: string;
  title: string;
  contains: string;
}

export interface SupportBundle {
  id: string;
  state: "pending" | "ready" | "failed";
  sections: string[];
  consent_email: string;
  created_at: string;
  size_bytes: number;
  sha256: string;
  redactions: number;
  error?: string;
  expires_at: string;
}

export const supportBundleApi = {
  sections: () =>
    request<{ sections: BundleSection[]; consent_text: string; note: string }>(
      "/api/v1/support-bundles/sections",
    ),
  list: () =>
    request<{ bundles: SupportBundle[] | null }>(
      "/api/v1/support-bundles",
    ).then((r) => r.bundles ?? []),
  create: (sections: string[], reason: string) =>
    request<SupportBundle>("/api/v1/support-bundles", {
      method: "POST",
      body: JSON.stringify({ sections, consent: true, reason }),
      headers: {
        "Idempotency-Key": `bundle-${Date.now()}-${Math.random().toString(36).slice(2)}`,
      },
    }),
  downloadURL: (id: string) =>
    `/api/v1/support-bundles/${encodeURIComponent(id)}/download`,
};

export function SupportBundleCard({
  isOwner,
  api = supportBundleApi,
}: {
  isOwner: boolean;
  api?: typeof supportBundleApi;
}) {
  const [sections, setSections] = useState<BundleSection[] | undefined>();
  const [consentText, setConsentText] = useState("");
  const [sectionNote, setSectionNote] = useState("");
  const [chosen, setChosen] = useState<Record<string, boolean>>({});
  const [consent, setConsent] = useState(false);
  const [reason, setReason] = useState("");
  const [bundles, setBundles] = useState<SupportBundle[]>([]);
  const [hidden, setHidden] = useState(false);
  const [note, setNote] = useState<
    { text: string; tone: "error" | "success" } | undefined
  >();
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!isOwner) return;
    let cancelled = false;
    Promise.all([api.sections(), api.list()])
      .then(([s, list]) => {
        if (cancelled) return;
        setSections(s.sections);
        setConsentText(s.consent_text);
        setSectionNote(s.note);
        setChosen(Object.fromEntries(s.sections.map((x) => [x.name, true])));
        setBundles(list);
      })
      .catch((err) => {
        // 404: the operator has not offered support bundles to this workspace.
        if (!cancelled && err instanceof ApiError && err.status === 404)
          setHidden(true);
      });
    return () => {
      cancelled = true;
    };
  }, [isOwner, api]);

  // While a bundle is being built, look again every few seconds.
  const building = bundles.some((b) => b.state === "pending");
  useEffect(() => {
    if (!building) return;
    const t = setInterval(() => {
      api
        .list()
        .then(setBundles)
        .catch(() => undefined);
    }, 3000);
    return () => clearInterval(t);
  }, [building, api]);

  if (!isOwner || hidden || !sections) return null;

  const picked = sections.filter((s) => chosen[s.name]).map((s) => s.name);
  const prepare = async () => {
    setBusy(true);
    setNote(undefined);
    try {
      const b = await api.create(picked, reason.trim());
      setBundles((list) => [b, ...list]);
      setConsent(false);
      setNote({
        text: "Consent recorded. The bundle is being prepared; it appears below when ready.",
        tone: "success",
      });
    } catch (err) {
      setNote({
        text:
          err instanceof Error ? err.message : "Could not prepare the bundle",
        tone: "error",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      className="card"
      style={{ marginTop: 20 }}
      aria-labelledby="support-bundle-h"
    >
      <h2 className="card-title" id="support-bundle-h">
        Support bundle
      </h2>
      <p className="tile-note">
        A diagnostic file for our support team, prepared only when you ask.
        Secrets and email addresses are removed first. You download it and
        decide whether to send it.
      </p>
      {sectionNote ? <p className="tile-note">{sectionNote}</p> : null}
      <fieldset>
        <legend className="tile-note">Include</legend>
        {sections.map((s) => (
          <label key={s.name} style={{ display: "block", marginBottom: 6 }}>
            <input
              type="checkbox"
              checked={!!chosen[s.name]}
              onChange={(e) =>
                setChosen((c) => ({ ...c, [s.name]: e.target.checked }))
              }
            />{" "}
            <strong>{s.title}</strong>{" "}
            <span className="tile-note">{s.contains}</span>
          </label>
        ))}
      </fieldset>
      <label htmlFor="support-bundle-reason" className="tile-note">
        Support ticket or reason (optional)
      </label>
      <input
        id="support-bundle-reason"
        className="input"
        value={reason}
        maxLength={200}
        onChange={(e) => setReason(e.target.value)}
      />
      <label style={{ display: "block", marginTop: 10 }}>
        <input
          type="checkbox"
          checked={consent}
          onChange={(e) => setConsent(e.target.checked)}
        />{" "}
        {consentText}
      </label>
      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
      <Button
        type="button"
        size="sm"
        style={{ marginTop: 10 }}
        disabled={busy || !consent || picked.length === 0}
        onClick={() => void prepare()}
      >
        Prepare support bundle
      </Button>
      {bundles.length > 0 ? (
        <ul
          className="platform-list"
          aria-label="Support bundles"
          style={{ marginTop: 12 }}
        >
          {bundles.map((b) => (
            <li key={b.id}>
              {new Date(b.created_at).toLocaleString()} ·{" "}
              {b.sections.join(", ")} ·{" "}
              {b.state === "ready" ? (
                <>
                  <a href={supportBundleApi.downloadURL(b.id)} download>
                    Download
                  </a>{" "}
                  <span className="tile-note">
                    {Math.ceil(b.size_bytes / 1024)} KB, {b.redactions} values
                    removed, SHA-256 {b.sha256.slice(0, 12)}…
                  </span>
                </>
              ) : b.state === "failed" ? (
                <span>failed: {b.error}</span>
              ) : (
                <span>being prepared…</span>
              )}
            </li>
          ))}
        </ul>
      ) : null}
    </Card>
  );
}
