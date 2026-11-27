import { useEffect, useMemo, useState } from "react";
import {
  Link,
  useSearchParams,
} from "react-router-dom";
import {
  Check,
  FilePlus,
  Fingerprint,
  Globe,
  LayoutTemplate,
  Mail,
  Printer,
  Search,
  ShieldCheck,
  Sparkles,
  Usb,
  X,
  type LucideIcon,
} from "lucide-react";
import {
  api,
  policyApi,
  type PolicyTemplate,
  type SessionInfo,
  type SimulationResult,
  type TemplatePack,
} from "../lib/api";
import { channelColor, channelLabel } from "../lib/format";
import {
  CHANNEL_LABELS,
  detectorLabel,
  POLICY_CHANNELS,
} from "../lib/policyForm";
import {
  nextEvalOrder,
  templateEditorState,
  verdictBadge,
} from "../lib/templates";
import { useAsync } from "../lib/useAsync";
import { useMediaQuery } from "../lib/useMediaQuery";
import { cn } from "@/lib/utils";
import { InfoTooltip } from "@/components/InfoTooltip";
import { PageHeader } from "@/components/PageHeader";
import { StatBand } from "@/components/StatBand";
import { StatusChip } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  PolicyEditor,
  type EditorState,
} from "./PolicyEditor";

/**
 * The template gallery (policy-templates.md): a tested policy per common
 * case, grouped into packs (the DPDP Act 2023 pack first -- the server's
 * own order), the way a new workspace gets useful rules without writing
 * them from scratch.
 *
 * The catalogue lives on the server (GET /api/v1/policy-templates, with a
 * country filter -- India first, which is the market the DPDP pack is
 * written for), and a card is a pre-fill, not a publish: one click opens
 * the policy editor with the rule behind the card, in Simulate, where the
 * administrator reads what it would have done against the fleet's own
 * history before deciding. Nothing the gallery does reaches a device;
 * publishing is still the Policies page's act.
 *
 * Restyle notes (the revamp's "hidden until the gap ships" list):
 *  - "Used by N workspaces" (GA26) and "In use here"/provenance (GA25)
 *    have no source, so the cards carry only real data: the verdict badge,
 *    the channels named in the document, and the data types it matches.
 *  - "Helps with" citations (GA25) are not rendered.
 *  - The framework chip row is the pack row: a template sits in one pack
 *    today, and the chip's count is the pack's own -- the documented
 *    interim for GA25.
 */

/* The channel squares a card shows, from the same joined read the
 * Channels view uses: up to four, the rest as a "+N" with its title. */
function channelsOf(match: unknown): string[] {
  const found = new Set<string>();
  const visit = (c: unknown) => {
    if (c == null || typeof c !== "object") return;
    const o = c as Record<string, unknown>;
    if (Array.isArray(o.channel)) {
      for (const ch of o.channel)
        if (typeof ch === "string" && ch) found.add(ch);
    }
    if (Array.isArray(o.all)) o.all.forEach(visit);
    if (Array.isArray(o.any)) o.any.forEach(visit);
  };
  visit(match);
  return found.size > 0 ? [...found] : ["*"];
}

/** The data-type words a template's detectors and labels name. */
function dataTypesOf(match: unknown): string[] {
  const out: string[] = [];
  const visit = (c: unknown) => {
    if (c == null || typeof c !== "object") return;
    const o = c as Record<string, unknown>;
    const data = o.data as Record<string, unknown> | undefined;
    if (data) {
      if (typeof data.detector === "string")
        out.push(detectorLabel(data.detector));
      if (typeof data.label === "string") out.push(data.label);
      if (typeof data.dataset === "string")
        out.push(`dataset ${data.dataset}`);
      if (typeof data.fingerprint === "string")
        out.push(`fingerprint ${data.fingerprint}`);
    }
    if (Array.isArray(o.all)) o.all.forEach(visit);
    if (Array.isArray(o.any)) o.any.forEach(visit);
  };
  visit(match);
  return [...new Set(out)];
}

/** The "In plain English" line of the preview, built from the document's
 *  own clauses -- nothing invented the server did not store. */
function plainEnglish(tpl: PolicyTemplate): string {
  const types = dataTypesOf(tpl.document.match);
  const channels = channelsOf(tpl.document.match).filter((c) => c !== "*");
  const parts: string[] = [];
  if (types.length)
    parts.push(`when ${types.join(" or ").toLowerCase()} is found`);
  if (channels.length)
    parts.push(
      `on ${
        channels.length <= 2
          ? channels.map((c) => channelLabel(c).toLowerCase()).join(" or ")
          : "these channels: " + channels.map((c) => channelLabel(c)).join(", ")
      }`,
    );
  const verb =
    tpl.verdict === "block"
      ? "it is stopped and recorded"
      : tpl.verdict === "warn"
        ? "the person is warned"
        : "it is recorded";
  return `${
    parts.length ? `${parts.join(", ")} -- ` : ""
  }${verb}: ${tpl.title.toLowerCase()}.`;
}

/** One card: the sentence, the verdict badge, and the click that opens
 *  the editor. Disabled while another card's editor is open (single
 *  editor instance -- the gallery never implies parallel editors). */
function TemplateCard({
  tpl,
  onOpen,
  onPreview,
  disabled,
}: {
  tpl: PolicyTemplate;
  onOpen: () => void;
  onPreview: () => void;
  disabled: boolean;
}) {
  const tone =
    // Block is danger, warn is warning, record is neutral (C3): recording
    // changes nothing for the user, so it is not coloured as an action.
    tpl.verdict === "block" ? "danger" : tpl.verdict === "warn" ? "warning" : "neutral";
  const channels = channelsOf(tpl.document.match).filter((c) => c !== "*");
  const shown = channels.slice(0, 4);
  const rest = channels.slice(4);
  return (
    <div
      className={cn(
        "card flex cursor-pointer flex-col gap-2 transition-colors",
        !disabled && "hover:border-intent-neutral-border",
        disabled && "cursor-default opacity-60",
      )}
      onClick={() => {
        if (disabled) return;
        onOpen();
      }}
      onKeyDown={(e) => {
        if (disabled) return;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onOpen();
        }
      }}
      role="button"
      tabIndex={disabled ? -1 : 0}
      aria-label={`${tpl.title}: ${verdictBadge(tpl.verdict)}`}
    >
      <div className="flex items-start justify-between gap-2">
        <span className="text-sm font-semibold leading-snug">{tpl.title}</span>
        <StatusChip variant="tint" tone={tone} aria-label={verdictBadge(tpl.verdict)}>
          {verdictBadge(tpl.verdict)}
        </StatusChip>
      </div>
      <p className="m-0 text-[13px] leading-normal text-foreground-secondary">
        {tpl.sentence}
      </p>
      <div className="flex flex-wrap items-center gap-1">
        {shown.map((ch) => (
          <span
            key={ch}
            className="inline-flex size-[26px] items-center justify-center rounded-[6px] border"
            style={{
              borderColor: channelColor(ch),
              color: channelColor(ch),
              background: `color-mix(in srgb, ${channelColor(ch)} 12%, transparent)`,
            }}
            title={channelLabel(ch)}
          >
            <ChannelIcon channel={ch} />
          </span>
        ))}
        {rest.length > 0 ? (
          <span
            className="text-xs text-foreground-secondary"
            title={rest.map((c) => channelLabel(c)).join(", ")}
          >
            +{rest.length}
          </span>
        ) : null}
      </div>
      <div className="mt-auto flex items-center justify-between gap-2 border-t border-border pt-2">
        <p className="tile-note m-0">
          Opens in the editor, in Simulate — then it is yours to change.
        </p>
        <InfoTooltip text="Shows the rules and message on the right without creating anything.">
          <Button
            intent="neutral"
            variant="ghost"
            size="sm"
            onClick={(e) => {
              e.stopPropagation();
              onPreview();
            }}
            disabled={disabled}
          >
            Preview
          </Button>
        </InfoTooltip>
      </div>
    </div>
  );
}

/** The 26 px channel square's icon: the six known channels, the rest a
 *  plain dot (no invented channel vocabulary). */
function ChannelIcon({ channel }: { channel: string }) {
  const map: Record<string, LucideIcon> = {
    browser_upload: Globe,
    email: Mail,
    usb: Usb,
    cloud_sync: ShieldCheck,
    ai_prompt: Sparkles,
    ai_response: Sparkles,
    print: Printer,
  };
  const Icon = map[channel];
  if (!Icon)
    return <Fingerprint aria-hidden="true" className="size-3.5" />;
  return <Icon aria-hidden="true" className="size-3.5" />;
}

export function PolicyTemplates({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [country, setCountry] = useState("");
  const templates = useAsync(
    () => policyApi.templates(country || undefined),
    [country],
    { onUnauthenticated },
  );
  // The gallery's eval order sits behind the tenant's own policies, so a
  // card that opens at order 100 does not tie one that already sits there.
  const policies = useAsync(() => api.policies(), [], {
    onUnauthenticated,
  });

  const [opened, setOpened] = useState<EditorState | undefined>();
  // The card in the preview sheet; the URL carries it (?preview=<id>), so a
  // shared link reopens the same sheet.
  const [preview, setPreview] = useState<string | undefined>();
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState("");

  // ?preview=<id> opens that card's sheet on arrival.
  useEffect(() => {
    const id = searchParams.get("preview");
    if (id) setPreview(id);
    // Once, on arrival.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Keep the address in step with the sheet and the search box.
  const setPreviewParam = (id: string | undefined) => {
    const next = new URLSearchParams(searchParams);
    if (id) next.set("preview", id);
    else next.delete("preview");
    if (query) next.set("q", query);
    else next.delete("q");
    setSearchParams(next, { replace: true });
  };

  const open = (tpl: PolicyTemplate) => {
    setOpened(
      templateEditorState(
        tpl,
        // The gallery's order sits behind the tenant's own policies, so a
        // card that opens at 100 does not tie one that already sits there.
        nextEvalOrder(policies.data ?? []),
      ),
    );
  };

  const isAdmin = session.role === "owner" || session.role === "admin";
  const packs: TemplatePack[] = templates.data?.packs ?? [];
  const countries = templates.data?.countries ?? [];
  // The card count is the server's own: the gallery never recomputes a
  // number the catalogue already reports.
  const count = templates.data?.count ?? 0;

  const allTemplates = packs.flatMap((p) =>
    p.templates.map((t) => ({ ...t, pack: p })),
  );
  const previewTpl =
    allTemplates.find((t) => t.id === preview) ??
    (preview ? undefined : undefined);

  // The card grid, narrowed by the search box (title + sentence).
  const visible = allTemplates.filter((t) => {
    if (!query) return true;
    const q = query.toLowerCase();
    return (
      t.title.toLowerCase().includes(q) ||
      t.sentence.toLowerCase().includes(q)
    );
  });

  // The simulation the preview sheet's "Simulate on last 7 days" runs
  // (policy-templates.md §4.5): nothing is published, and the per-channel
  // breakdown is GA21 (not shown).
  const [sim, setSim] = useState<
    { tplId: string; busy: boolean; result?: SimulationResult; error?: string } | undefined
  >();
  const runSim = (tpl: PolicyTemplate) => {
    setSim({ tplId: tpl.id, busy: true });
    policyApi
      .simulate({
        name: tpl.name,
        severity: tpl.severity,
        document: tpl.document,
        window_days: 7,
      })
      .then((result) =>
        setSim((s) => ({ tplId: tpl.id, busy: false, result })),
      )
      .catch((err) =>
        setSim((s) => ({
          ...s,
          busy: false,
          error: err instanceof Error ? err.message : "Could not simulate",
        })),
      );
  };

  const openPreview = (tpl: PolicyTemplate) => {
    setPreview(tpl.id);
    setPreviewParam(tpl.id);
    setSim(undefined);
  };
  const closePreview = () => {
    setPreview(undefined);
    setPreviewParam(undefined);
  };

  // The framework chip row: the packs themselves, with their own counts
  // (the documented GA25 interim -- a template sits in one pack today).
  const [packSel, setPackSel] = useState<string>("all");
  const shownPacks =
    packSel === "all" ? packs : packs.filter((p) => p.id === packSel);
  const shownCards =
    packSel === "all"
      ? visible
      : visible.filter((t) => t.pack.id === packSel);

  // Stat band (policy-templates.md §4.1): the "in use here" figure is
  // GA25 (hidden -- do not guess by name), so the fourth cell reads the
  // catalogue's own market count instead of inventing one.
  const statCells = [
    {
      key: "templates",
      icon: <LayoutTemplate aria-hidden="true" />,
      tileTone: "indigo" as const,
      value: count,
      label: "templates",
      hint: "The catalogue's own count, as the server reports it.",
    },
    {
      key: "frameworks",
      icon: <LayoutTemplate aria-hidden="true" />,
      tileTone: "emerald" as const,
      value: packs.length,
      label: packs.length
        ? "packs"
        : "packs covered",
      hint: "Frameworks a template is tagged with arrive with GA25; until then the packs are the only grouping the catalogue reports.",
    },
    {
      key: "markets",
      icon: <Globe aria-hidden="true" />,
      tileTone: "sky" as const,
      valueLabel: countries.length ? `${countries.length}` : "1",
      label: "markets",
      hint: "The markets the catalogue is written for; All markets is one select away.",
    },
    {
      key: "starts",
      icon: <Search aria-hidden="true" />,
      tileTone: "orange" as const,
      valueLabel: "Monitor",
      label: "how every template starts",
      hint: "Every template opens in Simulate: it logs matches and blocks nothing until you change it.",
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Policy templates"
        description={
          <>
            Start from a tested policy. Every template starts in Monitor, so
            nothing is blocked until you change it.{" "}
            <InfoTooltip text="Opens an empty policy in the editor as a draft.">
              <span className="inline-flex">
                <Button intent="neutral" size="sm" asChild>
                  <Link to="/policies/new?template=">
                    <FilePlus aria-hidden="true" />
                    Blank policy
                  </Link>
                </Button>
              </span>
            </InfoTooltip>
          </>
        }
      />

      <StatBand
        loading={templates.loading && !templates.data}
        cells={statCells}
      />

      {!isAdmin ? (
        <div
          role="note"
          className="rounded-lg border border-tone-warning-border bg-tone-warning-bg p-3 text-[13px] text-tone-warning-fg"
        >
          Opening a template is for everyone; saving the policy it pre-fills
          needs an admin role.
        </div>
      ) : null}

      {countries.length > 1 ? (
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="tpl-country" className="text-[13px] font-medium text-foreground-secondary">
            Market
          </label>
          <select
            id="tpl-country"
            value={country}
            onChange={(e) => setCountry(e.target.value)}
            className="h-8 rounded-md border border-input bg-card px-2 text-[13px]"
          >
            <option value="">All markets</option>
            {countries.map((c) => (
              <option key={c} value={c}>
                {c.charAt(0).toUpperCase() + c.slice(1)}
              </option>
            ))}
          </select>
        </div>
      ) : null}

      {/* The framework chip row: the catalogue's packs, multi-select off,
          "All" clears the others. */}
      {packs.length > 1 ? (
        <div
          className="flex flex-wrap items-center gap-1.5"
          role="group"
          aria-label="Framework"
        >
          <span className="mr-1 text-[12px] text-foreground-secondary">
            Framework
          </span>
          {[
            { id: "all", label: "All", n: count },
            ...packs.map((p) => ({ id: p.id, label: p.label, n: p.count })),
          ].map((c) => {
            const on = packSel === c.id;
            return (
              <button
                key={c.id}
                type="button"
                aria-pressed={on}
                onClick={() => setPackSel(on ? "all" : c.id)}
                className={cn(
                  "inline-flex h-[30px] items-center gap-1.5 rounded-full border px-3 text-[13px] font-medium",
                  on
                    ? "border-primary bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] text-link shadow-[0_0_0_3px_color-mix(in_srgb,var(--primary)_12%,transparent)]"
                    : "border-border text-foreground-secondary hover:border-primary hover:text-foreground",
                )}
              >
                {on ? <Check size={12} aria-hidden="true" /> : null}
                {c.label}
                <span
                  className={cn(
                    "text-[11px] tabular-nums",
                    on ? "text-link" : "text-foreground-secondary",
                  )}
                >
                  {c.n}
                </span>
              </button>
            );
          })}
        </div>
      ) : null}

      {/* The toolbar: the search box, and the result count. */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search
            size={14}
            aria-hidden="true"
            className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPreviewParam(undefined);
            }}
            placeholder="Search templates…"
            aria-label="Search templates"
            className="h-9 w-56 rounded-md border border-input bg-card pl-8 text-sm focus-visible:border-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
        </div>
        <span className="ml-auto text-[13px] tabular-nums text-foreground-secondary">
          {shownCards.length} of {count} templates
        </span>
      </div>

      {templates.error ? (
        <div
          role="alert"
          className="rounded-lg border border-border bg-card p-4 shadow-sm"
        >
          <p className="text-sm font-medium">Couldn't load templates</p>
          <Button
            intent="refresh"
            size="sm"
            onClick={() => templates.reload()}
            className="mt-2"
          >
            <Search aria-hidden="true" />
            Retry
          </Button>
        </div>
      ) : opened ? (
        <div>
          <PolicyEditor
            initial={opened}
            onSaved={() => {
              setOpened(undefined);
              policies.reload();
            }}
            onCancel={() => setOpened(undefined)}
          />
          <p className="tile-note">
            The policy was created in Simulate. Watch it on the{" "}
            <Link to="/policies">Policies</Link> page, then publish it when
            its evidence looks right.
          </p>
        </div>
      ) : templates.loading && !templates.data ? (
        <div
          role="status"
          className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3"
          aria-label="Loading templates"
        >
          {Array.from({ length: 6 }).map((_, i) => (
            <div
              key={i}
              aria-hidden="true"
              className="h-[132px] animate-pulse rounded-lg border border-border bg-card"
            />
          ))}
        </div>
      ) : (
        <>
          {shownPacks.map((pack) => {
            const cards =
              packSel === "all"
                ? visible.filter((t) => t.pack.id === pack.id)
                : visible;
            return (
              <section key={pack.id} className="flex flex-col gap-3">
                <div>
                  <h2 className="card-title m-0">
                    <LayoutTemplate size={16} aria-hidden="true" />
                    {pack.label}
                    {pack.country ? (
                      <StatusChip variant="tint" tone="neutral" title={`Written for ${pack.country}`}>
                        {pack.country}
                      </StatusChip>
                    ) : null}
                  </h2>
                  <p className="tile-note m-0">{pack.blurb} · {pack.count} {pack.count === 1 ? "start" : "starts"}</p>
                </div>
                <div
                  role="list"
                  aria-label={`${pack.label} templates`}
                  className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3"
                >
                  {(cards.length ? cards : pack.templates)
                    .filter((t) =>
                      packSel === "all"
                        ? visible.includes(t)
                        : true,
                    )
                    .map((tpl) => (
                      <TemplateCard
                        key={tpl.id}
                        tpl={tpl}
                        onOpen={() => open(tpl)}
                        onPreview={() => openPreview(tpl)}
                        disabled={opened !== undefined}
                      />
                    ))}
                </div>
              </section>
            );
          })}
          {packs.length === 0 ? (
            <div
              role="note"
              className="rounded-lg border border-tone-warning-border bg-tone-warning-bg p-3 text-[13px] text-tone-warning-fg"
            >
              No template is written for this market yet. The whole catalogue
              is one select away: All markets.
            </div>
          ) : null}
          {packs.length > 0 && shownCards.length === 0 ? (
            <p className="tile-note">No templates match these filters.</p>
          ) : null}
        </>
      )}

      {/* The preview sheet (policy-templates.md §4.5): the rules and the
          message, without creating anything. */}
      <Sheet open={previewTpl !== undefined} onOpenChange={(o) => (o ? setPreview(previewTpl!.id) : closePreview())}>
        <SheetContent side="right" className="w-full sm:max-w-[560px] lg:w-[min(720px,50vw)]">
          {previewTpl ? (
            <>
              <SheetHeader>
                <div className="flex items-center gap-2">
                  <span className="inline-flex size-9 items-center justify-center rounded-[10px] bg-[color-mix(in_srgb,var(--tile-indigo-bg)) text-[color-mix(in_srgb,var(--tile-indigo-fg))]">
                    <Fingerprint aria-hidden="true" />
                  </span>
                  <div>
                    <p className="text-[12px] text-foreground-secondary">
                      Template preview
                    </p>
                    <SheetTitle className="text-lg">
                      {previewTpl.title}
                    </SheetTitle>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <StatusChip variant="tint" tone="neutral">
                    Starts in Monitor
                  </StatusChip>
                  {previewTpl.pack ? (
                    <StatusChip variant="outline" tone="neutral">
                      {previewTpl.pack.label}
                    </StatusChip>
                  ) : null}
                </div>
                <SheetDescription className="sr-only">
                  The rules behind {previewTpl.title}, without creating anything.
                </SheetDescription>
              </SheetHeader>

              <div className="flex-1 space-y-4 overflow-y-auto px-4 py-3 text-sm">
                <section>
                  <h3 className="mb-1 text-[12px] font-medium text-foreground-secondary">
                    In plain English
                  </h3>
                  <p className="m-0 leading-normal text-foreground">
                    {plainEnglish(previewTpl)}
                  </p>
                </section>
                <section>
                  <h3 className="mb-1 text-[12px] font-medium text-foreground-secondary">
                    Rules
                  </h3>
                  <dl className="grid grid-cols-[120px_1fr] gap-y-1.5">
                    <dt className="text-[12px] text-foreground-secondary">
                      Data
                    </dt>
                    <dd className="m-0">
                      {dataTypesOf(previewTpl.document.match).length ? (
                        dataTypesOf(previewTpl.document.match).join(", ")
                      ) : (
                        "Whatever the other conditions select"
                      )}
                    </dd>
                    <dt className="text-[12px] text-foreground-secondary">
                      Channels
                    </dt>
                    <dd className="m-0">
                      {channelsOf(previewTpl.document.match)
                        .filter((c) => c !== "*")
                        .map((c) => channelLabel(c))
                        .join(" · ") || "Every channel"}
                    </dd>
                    <dt className="text-[12px] text-foreground-secondary">
                      Mode
                    </dt>
                    <dd className="m-0">
                      Monitor · designed to{" "}
                      {verdictBadge(previewTpl.verdict).toLowerCase()} once you
                      move it on
                    </dd>
                  </dl>
                </section>
                {previewTpl.message ? (
                  <section>
                    <h3 className="mb-1 text-[12px] font-medium text-foreground-secondary">
                      What the person sees (if you switch to Warn)
                    </h3>
                    <div className="rounded-[10px] bg-muted/45 p-3">
                      <p className="m-0 leading-normal">{previewTpl.message}</p>
                    </div>
                    <p className="tile-note m-0">
                      You can edit this text before publishing.
                    </p>
                  </section>
                ) : null}
                {sim && sim.tplId === previewTpl.id ? (
                  <section>
                    <h3 className="mb-1 text-[12px] font-medium text-foreground-secondary">
                      Last 7 days
                    </h3>
                    {sim.busy ? (
                      <p className="tile-note" role="status">
                        Simulating…
                      </p>
                    ) : sim.error ? (
                      <p className="tile-note attention" role="alert">
                        {sim.error}
                      </p>
                    ) : sim.result ? (
                      <div className="space-y-1 text-[13px]">
                        <p className="m-0 tabular-nums">
                          <strong>{sim.result.matched}</strong> matched on{" "}
                          {sim.result.affected_devices}{" "}
                          {sim.result.affected_devices === 1
                            ? "device"
                            : "devices"}{" "}
                          · {sim.result.affected_users} people
                        </p>
                        <p className="tile-note m-0">
                          Nothing is published by a simulation.
                        </p>
                      </div>
                    ) : null}
                  </section>
                ) : null}
              </div>

              <SheetFooter className="flex-wrap gap-2">
                <Button
                  intent="neutral"
                  variant="secondary"
                  size="sm"
                  onClick={() => runSim(previewTpl)}
                  disabled={sim?.busy}
                >
                  <Search aria-hidden="true" className={sim?.busy ? "animate-pulse" : undefined} />
                  {sim?.busy ? "Simulating…" : "Simulate on last 7 days"}
                </Button>
                <Button
                  size="sm"
                  onClick={() => {
                    setPreviewParam(undefined);
                    open(previewTpl);
                    closePreview();
                  }}
                >
                  <FilePlus aria-hidden="true" />
                  Use template
                </Button>
                <InfoTooltip text="Creates a draft policy from this template and opens it in the editor; devices get nothing until you publish.">
                  <span className="inline-flex" />
                </InfoTooltip>
              </SheetFooter>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}
