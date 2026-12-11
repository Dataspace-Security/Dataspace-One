import {
  Fragment,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  Link,
  useLocation,
  useNavigate,
  useSearchParams,
} from "react-router-dom";
import {
  Archive,
  Bot,
  Camera,
  Check,
  CircleDashed,
  Clipboard,
  Cloud,
  Eye,
  FileCheck,
  FilePen,
  FilePlus,
  GitBranch,
  Info,
  Globe,
  LayoutTemplate,
  Layers,
  Mail,
  Network,
  Play,
  PlusCircle,
  Printer,
  Search,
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
import { channelColor } from "../lib/format";
import {
  CHANNEL_LABELS,
  DESTINATION_KIND_LABELS,
  detectorLabel,
  emptyEditorState,
  type EditorState,
} from "../lib/policyForm";
import {
  nextEvalOrder,
  templateDocument,
  templateEditorState,
  verdictBadge,
} from "../lib/templates";
import { useAsync } from "../lib/useAsync";
import {
  templateUses,
  type TemplateFramework,
  type TemplateUse,
} from "../lib/api-p5";
import { Notice } from "../components/ui";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/PageHeader";
import { StatBand } from "@/components/StatBand";
import { ErrorState } from "@/components/ErrorState";
import { EmptyState } from "@/components/EmptyState";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ResetButton } from "./protectParts";
import { Hint } from "@/components/ui/hint";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
} from "@/components/ui/sheet";
import { PolicyEditor } from "./PolicyEditor";
import { v2Enabled } from "../lib/v2flag";
import { STATE_INFO } from "../lib/policyState";

/**
 * The template gallery: a ready-made policy per common case, grouped into
 * packs by use case, the DPDP Act 2023 pack first.
 *
 * The catalogue lives on the server (GET /api/v1/policy-templates, with a
 * country filter -- India first, which is the market the DPDP pack is
 * written for), and a card is a pre-fill, not a publish: one click opens
 * the policy editor with the rule behind the card, in Simulate, where the
 * administrator reads what it would have done against the fleet's own
 * history before deciding. Nothing the gallery does reaches a device;
 * publishing is still the Policies page's act.
 *
 * Layout (policy-templates.md): compact header and stat band, the pack chip
 * row (the catalogue groups by pack, not by framework, so the row says
 * "Pack"), the toolbar (search, Data type and Channel facets, Market), the
 * card grid, and a preview sheet. The search, chips and facets only narrow
 * what is shown; they start empty and nothing is stored.
 */

/** Where every template starts: v2 calls the Simulate rung Monitoring. */
const start = () => (v2Enabled() ? STATE_INFO.monitoring.label : "Simulate");

const startsHint = () =>
  `Every template opens in the editor in ${start()} and switched off: it records what it would have done and blocks nothing until you change it.`;

const openHint = () =>
  `Opens this template in the editor, in ${start()} and switched off; nothing is saved until you create the policy.`;

const CHANNEL_ICONS: Record<string, LucideIcon> = {
  usb: Usb,
  print: Printer,
  clipboard: Clipboard,
  browser_upload: Globe,
  email: Mail,
  cloud_sync: Cloud,
  network_share: Network,
  archive: Archive,
  screenshot: Camera,
  ai_prompt: Sparkles,
  ai_response: Bot,
  fim: FileCheck,
  file: FilePen,
  code_push: GitBranch,
};

const channelName = (c: string) => CHANNEL_LABELS[c] ?? c;

/** A market as a name ("india" → "India"), never the catalogue's raw tag. */
const marketName = (c: string) => c.charAt(0).toUpperCase() + c.slice(1);

function verdictTone(verdict: string): StatusTone {
  // Block is danger, warn is warning, record is neutral (C3): recording
  // changes nothing for the user, so it is not coloured as an action.
  return verdict === "block"
    ? "danger"
    : verdict === "warn"
      ? "warning"
      : "neutral";
}

function verdictTitle(tpl: PolicyTemplate): string {
  return `Once in force, this rule will ${
    tpl.verdict === "block"
      ? "stop"
      : tpl.verdict === "warn"
        ? "warn on"
        : "record"
  } ${tpl.title.toLowerCase()}`;
}

/** A template read through the editor's own form reader, so the card, the
 *  preview and the editor can never disagree about the rule. */
interface Card {
  tpl: PolicyTemplate;
  pack: TemplatePack;
  form: EditorState;
  detectors: string[];
}

function cardOf(tpl: PolicyTemplate, pack: TemplatePack): Card {
  const form = templateEditorState(tpl, 0);
  return {
    tpl,
    pack,
    form,
    detectors: form.detectors.filter((d) => d.detector).map((d) => d.detector),
  };
}

/* The decorative tile on a card: one tone per pack, by position. */
const TILES = [
  "bg-(--tile-indigo-bg) text-(--tile-indigo-fg)",
  "bg-(--tile-sky-bg) text-(--tile-sky-fg)",
  "bg-(--tile-orange-bg) text-(--tile-orange-fg)",
  "bg-(--tile-emerald-bg) text-(--tile-emerald-fg)",
];

/** A mono pack/market tag (the mockup's `.fw`). */
function Tag({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span
      title={title}
      className="inline-flex h-5 items-center rounded-[5px] border border-input bg-card px-1.5 font-mono text-[11px] font-medium text-foreground-secondary"
    >
      {children}
    </span>
  );
}

/** Up to four 26 px channel squares, the rest as "+N" with its title. */
function ChannelSquares({ channels }: { channels: string[] }) {
  if (channels.length === 0) {
    return (
      <span
        className="text-xs text-foreground-secondary"
        title="This template names no channel, so it fires on every channel."
      >
        Every channel
      </span>
    );
  }
  const shown = channels.slice(0, 4);
  const rest = channels.slice(4);
  return (
    <span className="inline-flex items-center gap-1">
      {shown.map((c) => {
        const Icon = CHANNEL_ICONS[c] ?? CircleDashed;
        return (
          <span
            key={c}
            title={channelName(c)}
            className="inline-grid size-[26px] place-items-center rounded-[7px] border border-border bg-card"
            style={{ color: channelColor(c) }}
          >
            <Icon aria-hidden="true" className="size-[15px]" />
            <span className="sr-only">{channelName(c)}</span>
          </span>
        );
      })}
      {rest.length ? (
        <span
          className="text-xs text-foreground-secondary"
          title={rest.map(channelName).join(", ")}
        >
          +{rest.length}
        </span>
      ) : null}
    </span>
  );
}

/** A faceted filter: dashed until applied, then solid teal (the same look
 *  as the shared data-table facets). */
function Facet({
  label,
  hint,
  values,
  applied,
  onToggle,
  onClear,
}: {
  label: string;
  /** What the facet groups by, as the trigger's tooltip. */
  hint?: string;
  values: { id: string; label: string; count: number }[];
  applied: string[];
  onToggle: (id: string) => void;
  onClear: () => void;
}) {
  const on = applied.length > 0;
  const nameOf = (id: string) => values.find((v) => v.id === id)?.label ?? id;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          title={hint}
          className={cn(
            "inline-flex h-[34px] items-center gap-1.5 rounded-md border px-2.5 text-[13px] outline-none focus-visible:ring-2 focus-visible:ring-ring",
            on
              ? "border-[color-mix(in_srgb,var(--primary)_60%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] text-link"
              : "border-dashed border-input bg-card text-foreground hover:bg-muted",
          )}
        >
          <PlusCircle
            aria-hidden="true"
            className={cn("size-3.5", on ? "text-primary" : "")}
          />
          <span className="font-medium">{label}</span>
          {on ? (
            <span className="ml-1 inline-flex gap-1 border-l border-border pl-2">
              {applied.map((v) => (
                <span
                  key={v}
                  className="rounded-[5px] bg-selection px-1.5 text-[11.5px] font-medium text-selection-foreground"
                >
                  {nameOf(v)}
                </span>
              ))}
            </span>
          ) : null}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="start"
        className="max-h-80 w-56 overflow-y-auto"
      >
        <DropdownMenuLabel>{label}</DropdownMenuLabel>
        {values.map((v) => (
          <DropdownMenuCheckboxItem
            key={v.id}
            checked={applied.includes(v.id)}
            onCheckedChange={() => onToggle(v.id)}
            onSelect={(e) => e.preventDefault()}
          >
            {v.label}
            <span className="ml-auto text-xs tabular-nums text-muted-foreground">
              {v.count}
            </span>
          </DropdownMenuCheckboxItem>
        ))}
        {on ? (
          <DropdownMenuItem onClick={onClear}>
            <X aria-hidden="true" />
            Clear
          </DropdownMenuItem>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

const toggleIn = (list: string[], v: string) =>
  list.includes(v) ? list.filter((x) => x !== v) : [...list, v];

export function PolicyTemplates({
  session,
  onUnauthenticated,
  onChoose,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  /** When set, a card or Blank policy hands the editor state to the caller
   *  (New policy) instead of opening an editor on this page. */
  onChoose?: (state: EditorState) => void;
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

  // Which of this workspace's policies came from which template (GA25).
  const uses = useAsync(() => templateUses(), [], { onUnauthenticated });
  const usesOf = useMemo(() => {
    const m = new Map<string, TemplateUse[]>();
    for (const u of uses.data ?? []) {
      m.set(u.template_id, [...(m.get(u.template_id) ?? []), u]);
    }
    return m;
  }, [uses.data]);
  // The framework chips live in the URL (?framework=dpdp,pci), so a reload
  // or a shared link keeps the selection (L12). The editor entry carries the
  // search along, so Back lands on the same selection.
  const [searchParams, setSearchParams] = useSearchParams();
  const fwSel = (searchParams.get("framework") ?? "")
    .split(",")
    .filter(Boolean);
  const setFwSel = (next: string[]) => {
    const sp = new URLSearchParams(searchParams);
    if (next.length) sp.set("framework", next.join(","));
    else sp.delete("framework");
    setSearchParams(sp, { replace: true });
  };
  const [opened, setOpened] = useState<EditorState | undefined>();
  const [previewId, setPreviewId] = useState<string | undefined>();
  // Narrowing only; every one starts empty.
  const [query, setQuery] = useState("");
  const [packSel, setPackSel] = useState<string[]>([]);
  const [typeSel, setTypeSel] = useState<string[]>([]);
  const [channelSel, setChannelSel] = useState<string[]>([]);

  // The editor is a page of its own here too (policy-editor.html): opening
  // it pushes a history entry on this address, marked in its state, so
  // Back -- the browser's, "← Policy templates", Cancel or a save -- returns
  // to the gallery.
  const location = useLocation();
  const navigate = useNavigate();
  const onEditorEntry =
    (location.state as { templateEditor?: boolean } | null)?.templateEditor ===
    true;
  const openEditor = (state: EditorState) => {
    setPreviewId(undefined);
    setOpened(state);
    if (!onEditorEntry)
      navigate(
        { pathname: location.pathname, search: location.search },
        { state: { templateEditor: true } },
      );
  };
  const closeEditor = () => {
    if (onEditorEntry) navigate(-1);
    else setOpened(undefined);
  };
  const wasEditorEntry = useRef(onEditorEntry);
  useEffect(() => {
    if (wasEditorEntry.current && !onEditorEntry) setOpened(undefined);
    wasEditorEntry.current = onEditorEntry;
  }, [onEditorEntry]);
  // An editor entry with no editor behind it (Forward after leaving, or a
  // reload while editing) steps back off itself rather than leave a history
  // entry that does nothing (RV-B-N3).
  useEffect(() => {
    if (!onEditorEntry || opened !== undefined) return;
    const idx = (window.history.state as { idx?: number } | null)?.idx ?? 0;
    if (idx > 0) navigate(-1);
    else
      navigate(
        { pathname: location.pathname, search: location.search },
        { replace: true, state: null },
      );
    // Only when the entry or the editor changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [onEditorEntry, opened === undefined]);
  // The editor page starts at its top, whatever the gallery was scrolled to.
  const editorOpen = opened !== undefined;
  useEffect(() => {
    if (!editorOpen) return;
    document
      .getElementById("template-editor-anchor")
      ?.scrollIntoView?.({ block: "start" });
  }, [editorOpen]);

  const choose = (state: EditorState) => {
    if (onChoose) {
      onChoose(state);
      return;
    }
    openEditor(state);
  };
  const open = (tpl: PolicyTemplate) => {
    choose(
      templateEditorState(
        tpl,
        // The gallery's order sits behind the tenant's own policies, so a
        // card that opens at 100 does not tie one that already sits there.
        nextEvalOrder(policies.data ?? []),
      ),
    );
  };

  const isAdmin = session.role === "owner" || session.role === "admin";
  const packs: TemplatePack[] = useMemo(
    () => templates.data?.packs ?? [],
    [templates.data],
  );
  const countries = templates.data?.countries ?? [];
  // The card count is the server's own: the gallery never recomputes a
  // number the catalogue already reports.
  const count = templates.data?.count ?? 0;

  const cards = useMemo(
    () => packs.flatMap((p) => p.templates.map((t) => cardOf(t, p))),
    [packs],
  );

  // Facet values with how many templates name each.
  const typeValues = useMemo(() => {
    const n = new Map<string, number>();
    for (const c of cards)
      for (const d of new Set(c.detectors)) n.set(d, (n.get(d) ?? 0) + 1);
    return [...n.entries()]
      .map(([id, count]) => ({ id, label: detectorLabel(id), count }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }, [cards]);
  const channelValues = useMemo(() => {
    const n = new Map<string, number>();
    for (const c of cards)
      for (const ch of c.form.channels) n.set(ch, (n.get(ch) ?? 0) + 1);
    return [...n.entries()]
      .map(([id, count]) => ({ id, label: channelName(id), count }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }, [cards]);

  const frameworks: TemplateFramework[] = templates.data?.frameworks ?? [];
  const fwLabel = (id: string) =>
    frameworks.find((f) => f.id === id)?.label ?? id;
  const inUse = cards.filter((c) => usesOf.has(c.tpl.id)).length;
  const packValues = packs.map((p) => ({
    id: p.id,
    label: p.label,
    count: p.count,
  }));

  const q = query.trim().toLowerCase();
  const visible = cards.filter(
    (c) =>
      (fwSel.length === 0 ||
        (c.tpl.frameworks ?? []).some((f) => fwSel.includes(f))) &&
      (packSel.length === 0 || packSel.includes(c.pack.id)) &&
      (typeSel.length === 0 || c.detectors.some((d) => typeSel.includes(d))) &&
      (channelSel.length === 0 ||
        c.form.channels.some((ch) => channelSel.includes(ch))) &&
      (!q ||
        c.tpl.title.toLowerCase().includes(q) ||
        c.tpl.sentence.toLowerCase().includes(q)),
  );
  const narrowed =
    q !== "" ||
    fwSel.length + packSel.length + typeSel.length + channelSel.length > 0;
  const reset = () => {
    setQuery("");
    setFwSel([]);
    setPackSel([]);
    setTypeSel([]);
    setChannelSel([]);
  };

  const preview = cards.find((c) => c.tpl.id === previewId);
  const loading = templates.loading && !templates.data;

  // The editor page: only the editor, under its back link.
  if (opened) {
    return (
      <div className="flex min-w-0 flex-col gap-2">
        <div
          id="template-editor-anchor"
          className="scroll-mt-40"
          aria-hidden="true"
        />
        <PolicyEditor
          initial={opened}
          onSaved={() => {
            closeEditor();
            policies.reload();
            // The new policy names its template: re-read the uses so the
            // card and "in use here" say so without a reload (L4).
            uses.reload();
          }}
          onCancel={closeEditor}
          back={{
            label: "Policy templates",
            to: "/policy-templates",
            onBack: closeEditor,
          }}
        />
        <p className="m-0 text-[13px] text-foreground-secondary">
          The policy was created in {start()}. Watch it on the{" "}
          <Link to="/policies" className="text-link hover:underline">
            Policies
          </Link>{" "}
          page, then publish it when its evidence looks right.
        </p>
      </div>
    );
  }

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <PageHeader
        title="Policy templates"
        description={`Start from a tested policy. Every template starts in ${start()}, so nothing is blocked until you change it.`}
        actions={
          isAdmin ? (
            <Hint
              text={`Opens an empty policy in the editor on this page, in ${start()}; nothing is saved until you create it.`}
            >
              <span className="inline-flex">
                <Button
                  type="button"
                  intent="neutral"
                  onClick={() =>
                    choose({
                      ...emptyEditorState(),
                      evalOrder: nextEvalOrder(policies.data ?? []),
                    })
                  }
                >
                  <FilePlus aria-hidden="true" />
                  Blank policy
                </Button>
              </span>
            </Hint>
          ) : undefined
        }
      />

      <StatBand
        loading={loading}
        cells={[
          {
            key: "templates",
            icon: <LayoutTemplate aria-hidden="true" />,
            tileTone: "indigo",
            value: count,
            label: "templates",
            hint: "The catalogue's own count for the market shown, as the server reports it.",
          },
          {
            key: "frameworks",
            icon: <Layers aria-hidden="true" />,
            tileTone: "sky",
            value: frameworks.length,
            label:
              frameworks.length === 1
                ? "framework covered"
                : "frameworks covered",
            hint: "Regulations and standards the templates shown help with, from the data each template protects.",
          },
          {
            key: "in-use",
            icon: <Check aria-hidden="true" />,
            tileTone: "emerald",
            value: uses.data ? inUse : undefined,
            valueLabel: uses.data ? undefined : "—",
            label: "in use here",
            hint: "Templates a policy in this workspace was created from; policies made before this was recorded are not counted.",
          },
          {
            key: "starts",
            icon: <Eye aria-hidden="true" />,
            tileTone: "orange",
            valueLabel: start(),
            countUp: false,
            label: "how every template starts",
            hint: startsHint(),
          },
        ]}
      />

      {!isAdmin ? (
        <Notice tone="warning">
          Opening a template is for everyone; saving the policy it pre-fills
          needs an admin role.
        </Notice>
      ) : null}

      {/* The framework chip row (policy-templates.md §4.2, GA25):
          multi-select, "All" clears the others. Packs are a facet below. */}
      {frameworks.length > 0 ? (
        <div className="flex items-start gap-2">
          <span
            className="mr-0.5 inline-flex h-[30px] shrink-0 cursor-help items-center text-[13px] text-muted-foreground"
            title="A framework counts every template whose data that law or standard covers, from any pack; a pack is only where the catalogue files a template, so the two counts differ."
          >
            Framework
          </span>
          <div
            role="group"
            aria-label="Framework"
            className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5 max-[767.98px]:flex-nowrap max-[767.98px]:overflow-x-auto"
          >
            {[
              {
                id: "",
                label: "All",
                n: count,
                title: undefined as string | undefined,
              },
              ...frameworks.map((f) => ({
                id: f.id,
                label: f.label,
                n: f.count,
                title: `Helps with ${f.citation}` as string | undefined,
              })),
            ].map((c) => {
              const on =
                c.id === "" ? fwSel.length === 0 : fwSel.includes(c.id);
              return (
                <button
                  key={c.id || "all"}
                  type="button"
                  aria-pressed={on}
                  title={c.title}
                  onClick={() =>
                    setFwSel(c.id === "" ? [] : toggleIn(fwSel, c.id))
                  }
                  className={cn(
                    "inline-flex h-[30px] shrink-0 items-center gap-1.5 rounded-full border px-3 text-[13px] outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring",
                    on
                      ? "border-primary bg-[color-mix(in_srgb,var(--primary)_12%,var(--card))] font-semibold text-link shadow-[0_0_0_3px_color-mix(in_srgb,var(--primary)_12%,transparent)]"
                      : "border-input bg-card font-medium text-foreground-secondary hover:border-primary hover:text-foreground",
                  )}
                >
                  {on && c.id !== "" ? (
                    <Check
                      aria-hidden="true"
                      className="size-3.5 text-primary"
                    />
                  ) : null}
                  {c.label}
                  <span
                    className={cn(
                      "text-[11px] font-medium tabular-nums",
                      on ? "text-link" : "text-muted-foreground",
                    )}
                  >
                    {c.n}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      ) : null}

      {/* The toolbar: search, facets, Market, Reset, the count. */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search
            aria-hidden="true"
            className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search templates…"
            aria-label="Search templates"
            className="h-[34px] w-[280px] max-w-full pl-8 text-[13px]"
          />
        </div>
        {packValues.length ? (
          <Facet
            label="Pack"
            hint="Where the catalogue files each template. A framework chip above counts every template that helps with that law, from any pack."
            values={packValues}
            applied={packSel}
            onToggle={(v) => setPackSel(toggleIn(packSel, v))}
            onClear={() => setPackSel([])}
          />
        ) : null}
        {typeValues.length ? (
          <Facet
            label="Data type"
            values={typeValues}
            applied={typeSel}
            onToggle={(v) => setTypeSel(toggleIn(typeSel, v))}
            onClear={() => setTypeSel([])}
          />
        ) : null}
        {channelValues.length ? (
          <Facet
            label="Channel"
            values={channelValues}
            applied={channelSel}
            onToggle={(v) => setChannelSel(toggleIn(channelSel, v))}
            onClear={() => setChannelSel([])}
          />
        ) : null}
        {countries.length > 0 ? (
          <span
            className={cn(
              "inline-flex h-[34px] items-center gap-1.5 rounded-md border pl-2.5 pr-1 text-[13px]",
              country
                ? "border-[color-mix(in_srgb,var(--primary)_60%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] text-link"
                : "border-dashed border-input bg-card text-foreground-secondary",
            )}
          >
            <label htmlFor="tpl-country" className="font-medium">
              Market
            </label>
            <Select
              value={country || "__all__"}
              onValueChange={(v) => setCountry(v === "__all__" ? "" : v)}
            >
              <SelectTrigger
                id="tpl-country"
                size="sm"
                className="h-7 border-0 bg-transparent pr-1 text-[13px] text-foreground shadow-none"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">All markets</SelectItem>
                {countries.map((c) => (
                  <SelectItem key={c} value={c}>
                    {marketName(c)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </span>
        ) : null}
        {narrowed ? <ResetButton onClick={reset} /> : null}
        <span className="ml-auto text-[13px] tabular-nums text-muted-foreground">
          {templates.data
            ? narrowed
              ? `${visible.length} of ${count} templates`
              : `${count} templates`
            : ""}
        </span>
      </div>

      {templates.error ? (
        <ErrorState
          what="templates"
          onRetry={templates.reload}
          hint={templates.error}
        />
      ) : loading ? (
        <div
          role="status"
          aria-label="Loading templates"
          className="grid gap-4 md:grid-cols-2 xl:grid-cols-3"
        >
          {Array.from({ length: 6 }).map((_, i) => (
            <div
              key={i}
              aria-hidden="true"
              className="h-[230px] animate-pulse rounded-lg border border-border bg-card"
            />
          ))}
        </div>
      ) : packs.length === 0 ? (
        <Notice tone="warning">
          No template is written for this market yet. The whole catalogue is one
          select away: All markets.
        </Notice>
      ) : visible.length === 0 ? (
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <EmptyState
            title="No templates match these filters."
            action={
              <Button type="button" intent="neutral" onClick={reset}>
                <X aria-hidden="true" />
                Reset
              </Button>
            }
          />
        </div>
      ) : (
        // One flat grid, as in the mockup, in the catalogue's own order
        // (pack by pack). Each card names its pack (and market) in its tags;
        // the Pack chips above narrow by it, each with its blurb as the
        // title and its count.
        <div
          className="grid gap-4 md:grid-cols-2 xl:grid-cols-3"
          aria-label="Templates"
          role="list"
        >
          {visible.map((c) => (
            <div key={c.tpl.id} role="listitem" className="flex min-w-0">
              <TemplateCard
                card={c}
                tile={
                  TILES[
                    Math.max(
                      0,
                      packs.findIndex((p) => p.id === c.pack.id),
                    ) % TILES.length
                  ]!
                }
                previewing={previewId === c.tpl.id}
                uses={usesOf.get(c.tpl.id) ?? []}
                fwLabel={fwLabel}
                onOpen={() => open(c.tpl)}
                onPreview={() => setPreviewId(c.tpl.id)}
                disabled={false}
              />
            </div>
          ))}
        </div>
      )}

      {preview ? (
        <PreviewSheet
          card={preview}
          uses={usesOf.get(preview.tpl.id) ?? []}
          frameworks={frameworks}
          onClose={() => setPreviewId(undefined)}
          onOpen={() => open(preview.tpl)}
        />
      ) : null}
    </div>
  );
}

/** One card: the sentence, its channels, the verdict it is designed for,
 *  and the click that opens the editor. */
function TemplateCard({
  card,
  tile,
  previewing,
  uses,
  fwLabel,
  onOpen,
  onPreview,
  disabled,
}: {
  card: Card;
  tile: string;
  previewing: boolean;
  /** Policies in this workspace created from this template (GA25). */
  uses: TemplateUse[];
  fwLabel: (id: string) => string;
  onOpen: () => void;
  onPreview: () => void;
  disabled: boolean;
}) {
  const { tpl, pack, form } = card;
  // The tile shows the template's first channel, so cards differ at a
  // glance (L12); a template on every channel keeps the template mark.
  const TileIcon =
    (form.channels[0] && CHANNEL_ICONS[form.channels[0]]) || LayoutTemplate;
  return (
    <article
      aria-current={previewing ? "true" : undefined}
      onClick={disabled ? undefined : onOpen}
      className={cn(
        "flex w-full min-w-0 flex-col gap-2.5 rounded-lg border p-[18px] shadow-sm transition-colors",
        disabled ? "opacity-60" : "cursor-pointer hover:border-input",
        // Selected as DESIGN-SYSTEM §5: a teal border, a 1 px ring with a
        // 5 px halo, and a faint teal fill.
        previewing
          ? "border-primary bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)]"
          : "border-border bg-card",
      )}
    >
      <div className="flex items-start gap-3">
        <span
          aria-hidden="true"
          className={cn(
            "inline-flex size-9 shrink-0 items-center justify-center rounded-[10px] [&_svg]:size-[18px]",
            tile,
          )}
        >
          <TileIcon />
        </span>
        <div className="min-w-0">
          <h3 className="m-0 text-[14.5px] leading-[1.35] font-semibold">
            {tpl.title}
          </h3>
          {previewing ? (
            <span className="inline-flex items-center gap-1 text-[11.5px] font-semibold text-link">
              <Eye aria-hidden="true" className="size-3" />
              Previewing
            </span>
          ) : null}
        </div>
      </div>
      <p className="m-0 text-[13px] leading-normal text-foreground-secondary">
        {tpl.sentence}
      </p>
      <div className="flex flex-wrap items-center gap-1.5">
        <ChannelSquares channels={form.channels} />
        <StatusChip
          variant="tint"
          tone={verdictTone(tpl.verdict)}
          title={verdictTitle(tpl)}
        >
          {verdictBadge(tpl.verdict)}
        </StatusChip>
      </div>
      <div className="flex flex-wrap items-center gap-1">
        {(tpl.frameworks ?? []).map((f) => (
          <Tag key={f} title={`Helps with ${fwLabel(f)}`}>
            {fwLabel(f)}
          </Tag>
        ))}
        <Tag title={pack.blurb ? `${pack.label}: ${pack.blurb}` : pack.label}>
          {pack.label}
        </Tag>
        {tpl.country ? (
          <Tag title={`Written for ${marketName(tpl.country)}`}>
            {marketName(tpl.country)}
          </Tag>
        ) : null}
      </div>
      <div
        className={cn(
          "mt-auto flex flex-wrap items-center gap-2 border-t pt-3",
          previewing
            ? "border-[color-mix(in_srgb,var(--primary)_30%,transparent)]"
            : "border-border",
        )}
      >
        {uses.length > 0 ? (
          <span className="min-w-0 flex-1">
            <StatusChip
              variant="outline"
              tone="success"
              title={`Created from this template: ${uses.map((u) => u.policy_name).join(", ")}`}
            >
              In use here
            </StatusChip>
          </span>
        ) : (
          <span
            className="min-w-0 flex-1 text-[12.5px] leading-normal text-muted-foreground"
            title={`Opens in the editor, in ${start()} — then it is yours to change.`}
          >
            Starts in {start()}
          </span>
        )}
        <Hint text="Shows the rules and message without creating anything.">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-[30px] bg-[color-mix(in_srgb,var(--primary)_9%,transparent)] px-2.5 text-[13px] text-link hover:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] hover:text-link"
            onClick={(e) => {
              e.stopPropagation();
              onPreview();
            }}
            disabled={disabled}
          >
            Preview
          </Button>
        </Hint>
        <Hint text={openHint()}>
          <Button
            type="button"
            intent="neutral"
            size="sm"
            className="h-[30px] px-2.5 text-[13px]"
            aria-label={`${tpl.title}: ${verdictBadge(tpl.verdict)}`}
            onClick={(e) => {
              e.stopPropagation();
              onOpen();
            }}
            disabled={disabled}
          >
            Use template
          </Button>
        </Hint>
      </div>
    </article>
  );
}

/** The preview sheet: the rules and the message, without creating
 *  anything, and an optional 7-day replay of the template. */
function PreviewSheet({
  card,
  uses,
  frameworks,
  onClose,
  onOpen,
}: {
  card: Card;
  uses: TemplateUse[];
  frameworks: TemplateFramework[];
  onClose: () => void;
  onOpen: () => void;
}) {
  const helps = frameworks.filter((f) =>
    (card.tpl.frameworks ?? []).includes(f.id),
  );
  const { tpl, pack, form } = card;
  const [sim, setSim] = useState<
    | { id: string; busy: boolean; result?: SimulationResult; error?: string }
    | undefined
  >();
  const mine = sim?.id === tpl.id ? sim : undefined;

  const run = () => {
    const id = tpl.id;
    setSim({ id, busy: true });
    policyApi
      .simulate({
        name: tpl.name,
        severity: tpl.severity,
        document: templateDocument(tpl),
        window_days: 7,
      })
      .then(
        (result) => setSim({ id, busy: false, result }),
        (err: unknown) =>
          setSim({
            id,
            busy: false,
            error: err instanceof Error ? err.message : "Could not simulate",
          }),
      );
  };

  const detectors = form.detectors.filter((d) => d.detector);
  const destinations = [
    ...form.destinationKinds.map((k) => DESTINATION_KIND_LABELS[k] ?? k),
    ...form.destinationGroups,
    ...form.destinationDomains,
  ];
  const kv =
    "grid grid-cols-1 gap-x-3.5 gap-y-2 text-[13.5px] sm:grid-cols-[120px_minmax(0,1fr)]";
  const h4 =
    "m-0 mb-2.5 text-xs font-semibold tracking-[0.02em] text-foreground-secondary";

  return (
    <Sheet
      open
      onOpenChange={(o) => {
        if (!o) onClose();
      }}
    >
      <SheetContent
        side="right"
        showCloseButton={false}
        className="w-full gap-0 bg-card p-0 sm:m-2 sm:h-[calc(100%-16px)] sm:w-[min(720px,calc(100vw-16px))] sm:max-w-[min(720px,calc(100vw-16px))] sm:rounded-[14px] sm:border sm:border-border"
      >
        <div className="flex items-start gap-3.5 border-b border-border px-5 pb-4 pt-[18px]">
          <span
            aria-hidden="true"
            className="inline-flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-(--tile-indigo-bg) text-(--tile-indigo-fg) [&_svg]:size-5"
          >
            <LayoutTemplate />
          </span>
          <div className="min-w-0 flex-1">
            <p className="m-0 text-xs text-foreground-secondary">
              Template preview
            </p>
            <SheetTitle className="m-0 mb-1.5 mt-0.5 text-lg font-semibold leading-snug tracking-tight">
              {tpl.title}
            </SheetTitle>
            <SheetDescription className="sr-only">
              The rules and message behind this template; nothing is created.
            </SheetDescription>
            <div className="flex flex-wrap items-center gap-1.5">
              <StatusChip variant="tint" tone="neutral" title={startsHint()}>
                <Eye aria-hidden="true" />
                Starts in {start()}
              </StatusChip>
              <StatusChip
                variant="tint"
                tone={verdictTone(tpl.verdict)}
                title={verdictTitle(tpl)}
              >
                {verdictBadge(tpl.verdict)}
              </StatusChip>
              {uses.length > 0 ? (
                <StatusChip variant="outline" tone="success">
                  In use here
                </StatusChip>
              ) : null}
              {helps.map((f) => (
                <Tag key={f.id}>{f.label}</Tag>
              ))}
              <Tag>{pack.label}</Tag>
              {tpl.country ? (
                <Tag title={`Written for ${marketName(tpl.country)}`}>
                  {marketName(tpl.country)}
                </Tag>
              ) : null}
            </div>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label="Close preview"
            title="Close preview"
            onClick={onClose}
          >
            <X aria-hidden="true" />
          </Button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 pb-4">
          <section className="py-3.5">
            <h4 className={h4}>In plain English</h4>
            <p className="m-0 text-sm leading-relaxed text-foreground-secondary">
              {tpl.sentence}
            </p>
          </section>
          <section className="border-t border-border py-3.5">
            <h4 className={h4}>Rules</h4>
            <dl className={cn("m-0", kv)}>
              <dt className="text-foreground-secondary">Data</dt>
              <dd className="m-0 flex min-w-0 flex-wrap items-center gap-1.5">
                {detectors.length ? (
                  detectors.map((d) => (
                    <StatusChip key={d.detector} variant="tint" tone="neutral">
                      {detectorLabel(d.detector)}
                      {d.minCount > 1 ? ` · ${d.minCount} or more` : ""}
                    </StatusChip>
                  ))
                ) : (
                  <span>
                    {form.label
                      ? `Files labelled ${form.label}`
                      : "Any content the other conditions select"}
                  </span>
                )}
              </dd>
              <dt className="text-foreground-secondary">Channels</dt>
              <dd className="m-0 min-w-0">
                {form.channels.length
                  ? form.channels.map(channelName).join(" · ")
                  : "Every channel"}
              </dd>
              {destinations.length || form.destinationAccount ? (
                <>
                  <dt className="text-foreground-secondary">Destinations</dt>
                  <dd className="m-0 min-w-0">
                    {form.destinationAccount
                      ? `${form.destinationAccount === "personal" ? "Personal" : "Company"} accounts`
                      : ""}
                    {form.destinationAccount && destinations.length
                      ? " · "
                      : ""}
                    {destinations.length
                      ? `${form.destinationMode === "allow" ? "anywhere except " : ""}${destinations.join(", ")}`
                      : ""}
                  </dd>
                </>
              ) : null}
              <dt className="text-foreground-secondary">Severity</dt>
              <dd className="m-0 capitalize">{tpl.severity}</dd>
              <dt className="text-foreground-secondary">
                {v2Enabled() ? "Goal" : "Mode"}
              </dt>
              <dd className="m-0">
                {start()}, switched off · designed to{" "}
                {verdictBadge(tpl.verdict).toLowerCase()} once you move it on
              </dd>
            </dl>
          </section>
          {tpl.message ? (
            <section className="border-t border-border py-3.5">
              <h4 className={h4}>What the person sees once it is enforced</h4>
              <div className="rounded-[10px] border border-border bg-muted/45 px-3.5 py-3 text-[13px] leading-normal text-foreground-secondary">
                {tpl.message}
              </div>
            </section>
          ) : null}
          {helps.length > 0 ? (
            <section className="border-t border-border py-3.5">
              <h4 className={h4}>Helps with</h4>
              <dl className={cn("m-0", kv)}>
                {helps.map((f) => (
                  <Fragment key={f.id}>
                    <dt>
                      <Tag>{f.label}</Tag>
                    </dt>
                    <dd className="m-0 min-w-0 text-foreground-secondary">
                      {f.citation}
                    </dd>
                  </Fragment>
                ))}
              </dl>
            </section>
          ) : null}
          {uses.length > 0 ? (
            <div className="flex items-start gap-2 rounded-[10px] border border-[color-mix(in_srgb,var(--primary)_22%,transparent)] bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))] px-3 py-2.5 text-[13px] text-foreground-secondary">
              <Info
                aria-hidden="true"
                className="mt-0.5 size-4 shrink-0 text-link"
              />
              <p className="m-0">
                {uses.map((u, i) => (
                  <Fragment key={u.policy_id}>
                    {i > 0 ? ", " : ""}
                    <Link
                      to={`/policies/${encodeURIComponent(u.policy_id)}`}
                      className="font-semibold text-foreground hover:text-link hover:underline"
                    >
                      {u.policy_name}
                    </Link>
                  </Fragment>
                ))}{" "}
                {uses.length === 1 ? "was" : "were"} created from this template.
                A new copy starts as a separate draft and doesn&apos;t change{" "}
                {uses.length === 1 ? "it" : "them"}.
              </p>
            </div>
          ) : null}
          {mine ? (
            <section
              className="border-t border-border py-3.5"
              aria-live="polite"
            >
              <h4 className={h4}>Last 7 days</h4>
              {mine.busy ? (
                <div
                  className="flex flex-col gap-2"
                  role="status"
                  aria-label="Simulating"
                >
                  <div className="h-4 w-2/3 animate-pulse rounded bg-muted" />
                  <div className="h-4 w-1/2 animate-pulse rounded bg-muted" />
                </div>
              ) : mine.error ? (
                <Notice>{mine.error}</Notice>
              ) : mine.result ? (
                <div className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-baseline gap-2">
                    <span className="text-[30px] font-semibold leading-none tracking-tight tabular-nums">
                      {mine.result.matched.toLocaleString()}
                    </span>
                    <span className="text-sm text-foreground-secondary">
                      would have matched, on {mine.result.affected_devices}{" "}
                      {mine.result.affected_devices === 1
                        ? "device"
                        : "devices"}{" "}
                      from {mine.result.affected_users}{" "}
                      {mine.result.affected_users === 1 ? "person" : "people"}
                    </span>
                  </div>
                  {Object.keys(mine.result.by_channel ?? {}).length > 0 ? (
                    <p className="m-0 text-[13px] text-foreground-secondary">
                      Top channels:{" "}
                      {Object.entries(mine.result.by_channel ?? {})
                        .sort((a, b) => b[1] - a[1])
                        .slice(0, 3)
                        .map(([c, n]) => `${channelName(c)} ${n}`)
                        .join(" · ")}
                    </p>
                  ) : null}
                  <p className="m-0 text-[12.5px] text-foreground-secondary">
                    {mine.result.newly_blocked > 0
                      ? `${mine.result.newly_blocked.toLocaleString()} of them are permitted today and would be newly blocked once enforced. `
                      : ""}
                    Replayed {mine.result.evaluated.toLocaleString()} recorded{" "}
                    {mine.result.evaluated === 1 ? "event" : "events"}
                    {mine.result.available > mine.result.evaluated
                      ? ` — a sample of ${mine.result.available.toLocaleString()}, so treat these as indicative`
                      : ""}
                    . Nothing was created or published.
                  </p>
                </div>
              ) : null}
            </section>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2 border-t border-border px-5 py-3.5">
          <Hint text="Replays this template against the events your devices recorded in the last 7 days; nothing is created or published.">
            <Button
              type="button"
              intent="approve"
              onClick={run}
              disabled={mine?.busy}
            >
              <Play aria-hidden="true" />
              {mine?.busy ? "Simulating…" : "Simulate on last 7 days"}
            </Button>
          </Hint>
          <span className="flex-1" />
          <Hint text={openHint()}>
            <Button type="button" onClick={onOpen}>
              <FilePlus aria-hidden="true" />
              Use template
            </Button>
          </Hint>
        </div>
      </SheetContent>
    </Sheet>
  );
}
