import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { useNavigate } from "react-router-dom";
import {
  ArrowRight,
  Database,
  FileCog,
  Laptop,
  Moon,
  Search,
  ShieldAlert,
  Sun,
  Monitor,
  UserCircle,
  LogOut,
  Compass,
} from "lucide-react";
import {
  ApiError,
  api,
  type SearchResults,
  type SessionInfo,
} from "../lib/api";
import {
  SCOPES,
  buildGroups,
  flatten,
  isPaletteShortcut,
  moveIndex,
  nextScope,
  normaliseQuery,
  type PaletteItem,
  type Scope,
} from "../lib/palette";
import { useThemeStore } from "../store/theme";
import { Chip } from "./ui";
import { Badge } from "@/components/ui/badge";
// Maps the domain tone names (lib/*.ts) onto shadcn badge variants, so a
// status badge keeps its meaning on the new primitives.
function badgeVariant(
  tone: string,
): "success" | "warning" | "destructive" | "muted" | "secondary" | "info" {
  switch (tone) {
    case "good":
    case "success":
      return "success";
    case "warning":
    case "serious":
      return "warning";
    case "critical":
      return "destructive";
    case "info":
      return "info";
    default:
      return "muted";
  }
}

/** How long typing pauses before the server is asked. */
const DEBOUNCE_MS = 150;
const PER_GROUP = 5;

const THEME_LABEL = {
  system: "Matching your device",
  light: "Light",
  dark: "Dark",
} as const;

/**
 * The command palette: one box that finds a page, a device, a person, an
 * incident, a policy or a dataset, and runs the three things a person does
 * from anywhere.
 *
 * Mounted only while open, so every opening starts fresh with the text that
 * opened it. Pages and actions are matched locally and appear at once; the
 * server is asked after a 150 ms pause and its groups slot in beneath. A
 * modal dialog with the focus held inside: Tab moves between scopes rather
 * than leaving, Esc closes, the arrows move, Enter opens. Rows are real
 * links so a middle-click still opens a new tab.
 */
export function CommandPalette({
  session,
  initialQuery,
  onClose,
  onSignOut,
}: {
  session: SessionInfo;
  initialQuery: string;
  onClose: () => void;
  onSignOut: () => void;
}) {
  const navigate = useNavigate();
  const theme = useThemeStore((s) => s.theme);
  const cycleTheme = useThemeStore((s) => s.cycle);

  const [query, setQuery] = useState(initialQuery);
  const [scope, setScope] = useState<Scope>("all");
  const [index, setIndex] = useState(0);
  const [results, setResults] = useState<SearchResults | null>(null);
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  // Each request is numbered; an answer to an older question is dropped,
  // so fast typing cannot show results for a query already replaced.
  const seq = useRef(0);
  // Read through a ref so a parent re-render handing down a new function
  // does not restart the debounce mid-typing.
  const signOutRef = useRef(onSignOut);
  signOutRef.current = onSignOut;

  const q = normaliseQuery(query);

  // Focus the box on open, put the caret at the end of whatever opened it,
  // and give focus back to where it was when the palette closes.
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const input = inputRef.current;
    if (input) {
      input.focus();
      input.setSelectionRange(input.value.length, input.value.length);
    }
    return () => previous?.focus?.();
  }, []);

  // Ask the server, debounced. An empty query asks nothing and shows the
  // pages and actions alone.
  useEffect(() => {
    if (!q) {
      setResults(null);
      setSearching(false);
      setError(undefined);
      return;
    }
    const mine = ++seq.current;
    setSearching(true);
    const timer = setTimeout(async () => {
      try {
        const res = await api.search(q, PER_GROUP);
        if (seq.current !== mine) return;
        setResults(res);
        setError(undefined);
      } catch (err) {
        if (seq.current !== mine) return;
        if (err instanceof ApiError && err.isUnauthenticated) {
          signOutRef.current();
          return;
        }
        setResults(null);
        setError(
          err instanceof Error ? err.message : "Search is not available",
        );
      } finally {
        if (seq.current === mine) setSearching(false);
      }
    }, DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [q]);

  const groups = useMemo(
    () =>
      buildGroups({
        role: session.role,
        query,
        results,
        scope,
        themeLabel: THEME_LABEL[theme],
      }),
    [session.role, query, results, scope, theme],
  );
  const items = useMemo(() => flatten(groups), [groups]);
  const selected = index >= 0 && index < items.length ? index : 0;

  // New query, new scope or new results: the selection returns to the top.
  useEffect(() => {
    setIndex(0);
  }, [q, scope, results]);

  // Keep the selected row in view as the arrows move.
  useEffect(() => {
    const row = listRef.current?.querySelector<HTMLElement>(
      '[aria-selected="true"]',
    );
    row?.scrollIntoView({ block: "nearest" });
  }, [selected, items]);

  const open = (item: PaletteItem) => {
    if (item.to) {
      onClose();
      navigate(item.to);
      return;
    }
    switch (item.action) {
      case "theme":
        // Stays open: the change is visible behind the dialog, and a person
        // cycling to the third option should not have to reopen twice.
        cycleTheme();
        return;
      case "signout":
        onClose();
        onSignOut();
        return;
      case "goto":
        setScope("pages");
        setQuery("");
        inputRef.current?.focus();
        return;
    }
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    switch (e.key) {
      case "Escape":
        e.preventDefault();
        onClose();
        return;
      case "ArrowDown":
        e.preventDefault();
        setIndex((i) => moveIndex(i, 1, items.length));
        return;
      case "ArrowUp":
        e.preventDefault();
        setIndex((i) => moveIndex(i, -1, items.length));
        return;
      case "Home":
        if (items.length > 0 && e.target === inputRef.current && !query) {
          e.preventDefault();
          setIndex(0);
        }
        return;
      case "End":
        if (items.length > 0 && e.target === inputRef.current && !query) {
          e.preventDefault();
          setIndex(items.length - 1);
        }
        return;
      case "Tab":
        // Tab never leaves the dialog: it steps the scope chips instead,
        // which is also what traps focus here. Shift+Tab steps back.
        e.preventDefault();
        setScope((s) => nextScope(s, e.shiftKey ? -1 : 1));
        return;
      case "Enter": {
        const item = items[selected];
        if (item) {
          e.preventDefault();
          open(item);
        }
        return;
      }
      default:
        // ⌘K while open closes, and the shell's own listener does that: it
        // toggles. Closing here as well made two toggles of one keypress --
        // closed, then opened again, empty.
        if (isPaletteShortcut(e)) e.preventDefault();
    }
  };

  const activeId = items[selected] ? rowId(items[selected]) : undefined;
  const nothing = q.length > 0 && !searching && !error && items.length === 0;

  return (
    <div
      className="palette-overlay"
      onMouseDown={(e) => {
        // A click on the dim backdrop closes; one inside the dialog does not.
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="palette"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onKeyDown={onKeyDown}
      >
        <div className="palette-head">
          <Search size={18} strokeWidth={2} aria-hidden="true" />
          <input
            ref={inputRef}
            className="palette-input"
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search devices, users, incidents, pages… or type a command"
            aria-label="Search"
            role="combobox"
            aria-expanded={items.length > 0}
            aria-controls="palette-results"
            aria-activedescendant={activeId}
            aria-autocomplete="list"
            autoComplete="off"
            spellCheck={false}
          />
          <kbd className="kbd">esc</kbd>
        </div>

        <div className="palette-scopes" aria-label="Scope">
          {SCOPES.map((s) => (
            <Chip
              key={s.id}
              on={scope === s.id}
              onClick={() => {
                setScope(s.id);
                inputRef.current?.focus();
              }}
            >
              {s.label}
            </Chip>
          ))}
        </div>

        <div
          className="palette-list"
          id="palette-results"
          role="listbox"
          aria-label="Results"
          ref={listRef}
        >
          {groups.map((g) => {
            const offset = items.indexOf(g.items[0]!);
            return (
              <div
                className="palette-group"
                key={g.id}
                role="group"
                aria-label={g.label}
              >
                <span className="eyebrow palette-group-label">{g.label}</span>
                {g.items.map((item, i) => (
                  <Row
                    key={item.key}
                    item={item}
                    selected={offset + i === selected}
                    onHover={() => setIndex(offset + i)}
                    onOpen={() => open(item)}
                  />
                ))}
              </div>
            );
          })}
          {searching && items.length === 0 ? (
            <div className="palette-empty">Searching…</div>
          ) : null}
          {error ? <div className="palette-empty">{error}</div> : null}
          {nothing ? (
            <div className="palette-empty">
              Nothing matches “{q}”. Try a hostname, an email, an incident id or
              a page name.
            </div>
          ) : null}
        </div>

        <div className="palette-foot">
          <span>
            <kbd className="kbd">↑</kbd> <kbd className="kbd">↓</kbd> move
          </span>
          <span>
            <kbd className="kbd">↵</kbd> open
          </span>
          <span>
            <kbd className="kbd">tab</kbd> next scope
          </span>
          <span className="palette-foot-note">
            Searches run server-side; results you cannot open are never listed.
          </span>
        </div>
      </div>
    </div>
  );
}

function rowId(item: PaletteItem): string {
  return "palette-row-" + item.key.replace(/[^a-zA-Z0-9_-]/g, "-");
}

const GROUP_ICON: Record<PaletteItem["group"], ReactNode> = {
  pages: <ArrowRight size={14} strokeWidth={2} aria-hidden="true" />,
  devices: <Laptop size={14} strokeWidth={2} aria-hidden="true" />,
  users: <UserCircle size={14} strokeWidth={2} aria-hidden="true" />,
  incidents: <ShieldAlert size={14} strokeWidth={2} aria-hidden="true" />,
  policies: <FileCog size={14} strokeWidth={2} aria-hidden="true" />,
  datasets: <Database size={14} strokeWidth={2} aria-hidden="true" />,
  actions: <Compass size={14} strokeWidth={2} aria-hidden="true" />,
};

function itemIcon(item: PaletteItem, theme: keyof typeof THEME_LABEL) {
  if (item.action === "signout") {
    return <LogOut size={14} strokeWidth={2} aria-hidden="true" />;
  }
  if (item.action === "theme") {
    return theme === "dark" ? (
      <Moon size={14} strokeWidth={2} aria-hidden="true" />
    ) : theme === "light" ? (
      <Sun size={14} strokeWidth={2} aria-hidden="true" />
    ) : (
      <Monitor size={14} strokeWidth={2} aria-hidden="true" />
    );
  }
  return GROUP_ICON[item.group];
}

/**
 * One result. An anchor when it goes somewhere, a button when it does
 * something; either way `aria-selected` is the keyboard cursor and the
 * mouse only moves it, never the focus, which stays in the box.
 */
function Row({
  item,
  selected,
  onHover,
  onOpen,
}: {
  item: PaletteItem;
  selected: boolean;
  onHover: () => void;
  onOpen: () => void;
}) {
  const theme = useThemeStore((s) => s.theme);
  const body = (
    <>
      <span className="palette-row-icon">{itemIcon(item, theme)}</span>
      <span className="palette-row-text">
        <span className="palette-row-title">{item.title}</span>
        {item.sub ? <span className="palette-row-sub">{item.sub}</span> : null}
      </span>
      <span className="palette-row-meta">
        {item.badge ? (
          <Badge variant={badgeVariant(item.badge.tone)}>
            <span
              className="size-1.5 shrink-0 rounded-full bg-current"
              aria-hidden="true"
            />
            {item.badge.label}
          </Badge>
        ) : null}
        {selected ? <kbd className="kbd">↵</kbd> : null}
      </span>
    </>
  );
  const common = {
    id: rowId(item),
    className: "palette-row",
    role: "option",
    "aria-selected": selected,
    tabIndex: -1,
    onMouseMove: onHover,
  };
  if (item.to) {
    return (
      <a
        {...common}
        href={item.to}
        onClick={(e) => {
          // Plain clicks go through the router; modified clicks keep their
          // browser meaning (new tab, new window).
          if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
          e.preventDefault();
          onOpen();
        }}
      >
        {body}
      </a>
    );
  }
  return (
    <button {...common} type="button" onClick={onOpen}>
      {body}
    </button>
  );
}
