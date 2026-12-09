import { useEffect, useState } from "react";
import { Navigate, NavLink, Route, Routes } from "react-router-dom";
import { LanguagePicker, MyRequests } from "../pages/MyRequests";
import { dirOf, t, usePortalLang } from "../lib/i18n";
import { LogOut, ShieldCheck } from "lucide-react";
import { api, ApiError, type SessionInfo } from "../lib/api";
import { selfServiceApi } from "../lib/api-p4";
import { MyActivity } from "../pages/MyActivity";
import { Avatar, ThemeToggle } from "./ui";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

/**
 * The employee's whole console (docs/screens/my-activity.md §2, "Shell
 * decision"): its own header and My activity, with no sidebar, no inset
 * panel and no breadcrumbs. Used for the employee role, the one role that
 * can reach no admin page -- every other path lands back on /my-activity,
 * and the server refuses that role every API outside its self-service list
 * anyway.
 */
export function EmployeeShell({
  session,
  onSignedOut,
}: {
  session: SessionInfo;
  onSignedOut: () => void;
}) {
  // The workspace's display name for the header, from the employee's own
  // summary (the tenant endpoint is for administrators). Best effort.
  const [organisation, setOrganisation] = useState<string | undefined>();
  useEffect(() => {
    let cancelled = false;
    selfServiceApi
      .mySummary()
      .then((s) => {
        if (!cancelled && s.organisation) setOrganisation(s.organisation);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    document.title = "My activity · DSS ONE";
  }, []);

  const signOut = async () => {
    try {
      await api.signOut();
    } catch (err) {
      if (!(err instanceof ApiError)) console.error(err);
    }
    onSignedOut();
  };

  const name = session.email.split("@")[0] ?? session.email;
  const lang = usePortalLang((s) => s.lang);
  // The page's language follows the portal's, for screen readers and
  // hyphenation (WCAG 3.1.1); restored for whoever signs in next.
  useEffect(() => {
    const html = document.documentElement;
    const before = { lang: html.lang, dir: html.dir };
    html.lang = lang;
    html.dir = dirOf(lang);
    return () => {
      html.lang = before.lang;
      html.dir = before.dir;
    };
  }, [lang]);

  return (
    <div className="min-h-dvh bg-card">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header
        data-testid="employee-header"
        className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-border bg-card/88 px-6 backdrop-blur-[10px] max-sm:px-3.5"
      >
        <span
          aria-hidden="true"
          className="flex size-[30px] shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-primary to-[color-mix(in_srgb,var(--primary)_60%,#0b3b46)] text-primary-foreground"
        >
          <ShieldCheck size={16} strokeWidth={2.2} />
        </span>
        <span className="text-[15px] font-semibold max-sm:hidden">DSS ONE</span>
        <span aria-hidden="true" className="h-5 w-px bg-border max-sm:hidden" />
        {/* PRD 40: the portal's two pages and its language, in the
            portal's own language. */}
        <nav aria-label={t(lang, "portal.name")} lang={lang} dir={dirOf(lang)}>
          <ul className="flex items-center gap-1">
            {(
              [
                ["/my-activity", "nav.activity"],
                ["/my-requests", "nav.requests"],
              ] as const
            ).map(([to, key]) => (
              <li key={to}>
                <NavLink
                  to={to}
                  className={({ isActive }) =>
                    `rounded-md px-2 py-1 text-sm font-medium ${isActive ? "bg-muted text-foreground" : "text-foreground-secondary hover:text-foreground"}`
                  }
                >
                  {t(lang, key)}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        <LanguagePicker />

        <span className="ms-auto truncate text-[13px] text-muted-foreground max-sm:hidden">
          {organisation ?? ""}
        </span>
        <ThemeToggle className="ms-auto size-[34px] max-lg:size-10 sm:ms-0" />
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              className="flex items-center gap-2 rounded-full py-0.5 pe-1 ps-0.5 hover:bg-muted"
              aria-label={`Account: ${name}`}
              title={session.email}
            >
              <Avatar
                email={session.email}
                className="size-8 bg-tone-info-bg text-xs font-semibold text-tone-info-fg ring-2 ring-border max-lg:size-10"
              />
              <b className="text-[13.5px] font-medium max-sm:hidden">{name}</b>
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-60">
            <DropdownMenuLabel>
              <span className="avatar-menu-who">
                <b>{session.email}</b>
                <span>Employee</span>
              </span>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              variant="destructive"
              onSelect={() => void signOut()}
              aria-label="Sign out"
            >
              <LogOut aria-hidden="true" /> Sign out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </header>
      <main
        id="main"
        className="mx-auto max-w-[1160px] px-6 pt-7 pb-14 max-sm:px-3.5 max-sm:pt-[18px]"
      >
        <Routes>
          <Route
            path="/my-activity"
            element={
              <MyActivity
                session={session}
                onUnauthenticated={onSignedOut}
                employee
              />
            }
          />
          <Route
            path="/my-requests"
            element={<MyRequests onUnauthenticated={onSignedOut} />}
          />
          <Route path="*" element={<Navigate to="/my-activity" replace />} />
        </Routes>
      </main>
    </div>
  );
}
