import { useState } from "react";
import { relativeTime } from "../../lib/format";
import {
  FLEET_RINGS,
  patchLiveApi,
  type WindowsChannels,
} from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { Notice } from "../../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CARD, NUM } from "./shared";

/**
 * Windows' own update channels beside DSS One (PRD 7.5): Windows Update for
 * Business deferrals per fleet ring, which each Windows device receives in
 * its signed ops document and writes to the Windows Update policy values,
 * and whether OS patches are left to ConfigMgr on devices with its client.
 */
export function WindowsChannelsCard() {
  const settings = useAsync(() => patchLiveApi.windowsChannels(), []);
  const [draft, setDraft] = useState<WindowsChannels | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const s = draft ?? settings.data?.settings;
  if (!s) return settings.error ? <Notice>{settings.error}</Notice> : null;
  const set = (p: Partial<WindowsChannels>) => {
    setSaved(false);
    setDraft({ ...s, ...p });
  };
  const setRing = (
    i: number,
    field: "quality_days" | "feature_days",
    v: number,
  ) =>
    set({ rings: s.rings.map((r, j) => (j === i ? { ...r, [field]: v } : r)) });

  return (
    <form
      className={CARD}
      aria-label="Windows update channels"
      onSubmit={(e) => {
        e.preventDefault();
        setBusy(true);
        setError(undefined);
        patchLiveApi
          .setWindowsChannels(s)
          .then((next) => {
            setDraft(next.settings);
            setSaved(true);
            settings.reload();
          })
          .catch((err) =>
            setError(err instanceof Error ? err.message : "Could not save"),
          )
          .finally(() => setBusy(false));
      }}
    >
      <h3 className="m-0 text-[15px] font-semibold tracking-tight">
        Windows Update for Business and ConfigMgr
      </h3>
      <p className="mt-0.5 mb-3 text-[13px] text-foreground-secondary">
        With Windows Update for Business on, each Windows device holds Windows'
        own updates back by its fleet ring's deferral, so Windows Update follows
        the same pilot-to-general order as DSS One deployments. Devices report
        the values in force, including ones Group Policy or Intune set.
        {s.updated_by && s.updated_at
          ? ` Last changed by ${s.updated_by} ${relativeTime(s.updated_at)}.`
          : ""}
      </p>
      {error ? <Notice>{error}</Notice> : null}
      {saved ? (
        <Notice tone="success">
          Saved. Devices apply it with their next ops document.
        </Notice>
      ) : null}
      <label className="mb-2 flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={s.wufb_enabled}
          onChange={(e) => set({ wufb_enabled: e.target.checked })}
          aria-label="Turn on Windows Update for Business deferrals"
        />
        Turn on Windows Update for Business deferrals
      </label>
      {s.wufb_enabled ? (
        <table className="mb-3 text-sm">
          <thead>
            <tr className="text-left">
              <th>Ring</th>
              <th>Quality updates (days, 0-30)</th>
              <th>Feature updates (days, 0-365)</th>
            </tr>
          </thead>
          <tbody>
            {s.rings.map((r, i) => (
              <tr key={FLEET_RINGS[i] ?? i}>
                <td className="capitalize">{FLEET_RINGS[i] ?? `ring ${i}`}</td>
                <td>
                  <Input
                    type="number"
                    className={NUM}
                    min={0}
                    max={30}
                    aria-label={`${FLEET_RINGS[i]} quality deferral`}
                    value={r.quality_days}
                    onChange={(e) =>
                      setRing(i, "quality_days", Number(e.target.value))
                    }
                  />
                </td>
                <td>
                  <Input
                    type="number"
                    className={NUM}
                    min={0}
                    max={365}
                    aria-label={`${FLEET_RINGS[i]} feature deferral`}
                    value={r.feature_days}
                    onChange={(e) =>
                      setRing(i, "feature_days", Number(e.target.value))
                    }
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      <label className="mb-3 flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={s.configmgr_defer_os}
          onChange={(e) => set({ configmgr_defer_os: e.target.checked })}
          aria-label="Leave OS patches to ConfigMgr"
        />
        On devices with a ConfigMgr client, leave OS patches (cumulative
        updates, feature upgrades, Windows Update installs) to ConfigMgr.
        Updates ConfigMgr has deployed to a device are never installed by DSS
        One as well, whatever this says.
      </label>
      <Button type="submit" intent="approve" disabled={busy}>
        Save
      </Button>
    </form>
  );
}
