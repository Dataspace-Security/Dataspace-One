import { useEffect, useState } from "react";
import {
  privacyApi,
  type MonitoringScope,
  type MonitoringWindow,
} from "../lib/privacy";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
const DAY_LABELS: Record<string, string> = {
  mon: "Mon",
  tue: "Tue",
  wed: "Wed",
  thu: "Thu",
  fri: "Fri",
  sat: "Sat",
  sun: "Sun",
};

const lines = (text: string) =>
  text
    .split(/\r?\n|,/)
    .map((s) => s.trim())
    .filter(Boolean);

/**
 * Settings › Employee notice & privacy › Not monitored (PRD 38).
 *
 * Folders, sites and weekly windows the workspace's agents must not watch
 * at all: inside them a device reads nothing, decides nothing and records
 * nothing. Each one is a hole in data protection the workspace chooses on
 * purpose, so the page says so, a change is audited, and it reaches devices
 * in the signed policy bundle (published on save).
 */
export function MonitoringExclusions({ canEdit }: { canEdit: boolean }) {
  const [loaded, setLoaded] = useState(false);
  const [paths, setPaths] = useState("");
  const [hosts, setHosts] = useState("");
  const [windows, setWindows] = useState<MonitoringWindow[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | undefined>();

  const show = (s: MonitoringScope) => {
    setPaths((s.paths ?? []).join("\n"));
    setHosts((s.hosts ?? []).join("\n"));
    setWindows(s.windows ?? []);
  };

  useEffect(() => {
    let live = true;
    privacyApi
      .monitoringExclusions()
      .then((s) => {
        if (!live) return;
        show(s);
        setLoaded(true);
      })
      .catch((err) => {
        if (live)
          setMessage(err instanceof Error ? err.message : "Could not load");
      });
    return () => {
      live = false;
    };
  }, []);

  const save = async () => {
    setBusy(true);
    setMessage(undefined);
    try {
      const saved = await privacyApi.setMonitoringExclusions({
        paths: lines(paths),
        hosts: lines(hosts),
        windows,
      });
      show(saved);
      setMessage(
        saved.bundle_published
          ? "Saved and published. Devices stop watching these with their next policy update."
          : "Saved. Devices pick this up with the next policy publish.",
      );
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const setWindow = (i: number, w: MonitoringWindow) =>
    setWindows(windows.map((old, j) => (j === i ? w : old)));

  return (
    <section
      aria-labelledby="monitoring-exclusions-title"
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      <h2
        id="monitoring-exclusions-title"
        className="text-[15px] font-semibold tracking-tight text-foreground"
      >
        Not monitored
      </h2>
      <p className="mb-3 text-[13px] text-foreground-secondary">
        Folders, sites and times your devices do not watch at all: nothing is
        read, decided or recorded there, so no policy applies either. Use it for
        what is a person&apos;s own — a personal folder, their bank, a health
        portal, a lunch break. Every change is recorded in the audit log.
      </p>
      {loaded ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <label className="flex flex-col gap-1.5 text-[13px] font-medium">
            Folders
            <Textarea
              aria-label="Folders not monitored"
              value={paths}
              disabled={!canEdit || busy}
              placeholder={"Personal\n/home/shared/HR-private"}
              onChange={(e) => setPaths(e.target.value)}
              rows={4}
            />
            <span className="text-[12px] font-normal text-foreground-secondary">
              One per line. A name (Personal) is skipped wherever it is; a path
              is skipped with everything under it.
            </span>
          </label>
          <label className="flex flex-col gap-1.5 text-[13px] font-medium">
            Sites
            <Textarea
              aria-label="Sites not monitored"
              value={hosts}
              disabled={!canEdit || busy}
              placeholder={"netbanking.bank.example\n*.health.example"}
              onChange={(e) => setHosts(e.target.value)}
              rows={4}
            />
            <span className="text-[12px] font-normal text-foreground-secondary">
              One per line. *.example.com covers the site and everything under
              it.
            </span>
          </label>
          <div className="lg:col-span-2">
            <div className="text-[13px] font-medium">Times</div>
            <ul className="m-0 mt-1.5 flex list-none flex-col gap-2 p-0">
              {windows.map((w, i) => (
                <li
                  key={i}
                  className="flex flex-wrap items-center gap-2 text-[12.5px]"
                >
                  <span role="group" aria-label={`Days for time ${i + 1}`}>
                    {DAYS.map((d) => (
                      <label
                        key={d}
                        className="mr-1.5 inline-flex items-center gap-0.5"
                      >
                        <input
                          type="checkbox"
                          disabled={!canEdit || busy}
                          checked={(w.days ?? []).includes(d)}
                          onChange={(e) =>
                            setWindow(i, {
                              ...w,
                              days: e.target.checked
                                ? [...(w.days ?? []), d]
                                : (w.days ?? []).filter((x) => x !== d),
                            })
                          }
                        />
                        {DAY_LABELS[d]}
                      </label>
                    ))}
                  </span>
                  <Input
                    aria-label={`Start of time ${i + 1}`}
                    type="time"
                    className="h-8 w-28"
                    disabled={!canEdit || busy}
                    value={w.start}
                    onChange={(e) =>
                      setWindow(i, { ...w, start: e.target.value })
                    }
                  />
                  to
                  <Input
                    aria-label={`End of time ${i + 1}`}
                    type="time"
                    className="h-8 w-28"
                    disabled={!canEdit || busy}
                    value={w.end}
                    onChange={(e) =>
                      setWindow(i, { ...w, end: e.target.value })
                    }
                  />
                  {canEdit ? (
                    <Button
                      variant="outline"
                      size="sm"
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        setWindows(windows.filter((_, j) => j !== i))
                      }
                    >
                      Remove
                    </Button>
                  ) : null}
                </li>
              ))}
            </ul>
            <p className="mt-1 text-[12px] text-foreground-secondary">
              In each device&apos;s own time. No day ticked means every day; an
              end before the start runs past midnight.
            </p>
            {canEdit ? (
              <Button
                variant="outline"
                size="sm"
                type="button"
                className="mt-2"
                disabled={busy}
                onClick={() =>
                  setWindows([
                    ...windows,
                    {
                      days: ["mon", "tue", "wed", "thu", "fri"],
                      start: "13:00",
                      end: "14:00",
                    },
                  ])
                }
              >
                Add a time
              </Button>
            ) : null}
          </div>
          {canEdit ? (
            <div className="lg:col-span-2">
              <Button type="button" disabled={busy} onClick={() => void save()}>
                Save and publish
              </Button>
            </div>
          ) : (
            <p className="text-[12px] text-foreground-secondary lg:col-span-2">
              Only an owner or administrator can change what is not monitored.
            </p>
          )}
        </div>
      ) : null}
      {message ? (
        <p className="mt-2 text-[12px] text-foreground-secondary" role="status">
          {message}
        </p>
      ) : null}
    </section>
  );
}
