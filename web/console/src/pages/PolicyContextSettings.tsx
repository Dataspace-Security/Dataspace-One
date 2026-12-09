import { useEffect, useState } from "react";
import { ApiError } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  DAY_LABELS,
  WEEK_DAYS,
  contextApi,
  type CorporateSubnet,
  type PolicyContextSettings as Settings,
} from "../lib/policyContext";

const CARD = "min-w-0 rounded-lg border border-border bg-card p-5 shadow-sm";
const LABEL = "text-[13px] font-medium text-foreground";
const NOTE = "m-0 text-[12.5px] leading-normal text-foreground-secondary";

/** Splits a comma or newline separated field into its entries. */
export function splitList(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Settings › Policy context (PRD 3.2): what the time, network, location and
 * compliance conditions compare against. Business hours and the corporate
 * network travel to devices in the next published bundle; a site's country
 * and the patch age reach each device with its next ops poll.
 */
export function PolicyContextSettings({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const loaded = useAsync(() => contextApi.settings(), [], {
    onUnauthenticated,
  });
  const [s, setS] = useState<Settings | undefined>();
  const [suffixes, setSuffixes] = useState("");
  const [vpn, setVpn] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();

  useEffect(() => {
    if (!loaded.data) return;
    setS(loaded.data);
    setSuffixes(loaded.data.dns_suffixes.join(", "));
    setVpn(loaded.data.vpn_interfaces.join(", "));
  }, [loaded.data]);

  if (!s) {
    return loaded.error ? (
      <Notice tone="error">
        The policy context settings could not be read.
      </Notice>
    ) : null;
  }
  const update = (patch: Partial<Settings>) => setS({ ...s, ...patch });
  const setSubnet = (i: number, patch: Partial<CorporateSubnet>) =>
    update({
      corporate_subnets: s.corporate_subnets.map((x, j) =>
        j === i ? { ...x, ...patch } : x,
      ),
    });

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const saved = await contextApi.saveSettings({
        business_days: s.business_days,
        business_start: s.business_start,
        business_end: s.business_end,
        business_timezone: s.business_timezone,
        corporate_subnets: s.corporate_subnets.filter((x) => x.cidr.trim()),
        dns_suffixes: splitList(suffixes),
        vpn_interfaces: splitList(vpn),
        sites: s.sites.filter((x) => x.name.trim()),
        patch_max_age_days: s.patch_max_age_days,
      });
      setS(saved);
      setSuffixes(saved.dns_suffixes.join(", "));
      setVpn(saved.vpn_interfaces.join(", "));
      setNote(
        "Saved. Devices pick up business hours and the corporate network with the next published bundle.",
      );
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "The settings were not saved.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Policy context"
        description="What time, network, location and compliance conditions in policies compare against. Each device decides on its own, offline too; nothing here asks a device to reach the network."
      />

      <section className={CARD} aria-labelledby="pc-hours">
        <h2 id="pc-hours" className="mt-0 text-[15px] font-semibold">
          Business hours
        </h2>
        <p className={NOTE}>
          Read by each device in its own time zone. The time zone below is used
          only to replay events from agents that did not report theirs.
        </p>
        <div
          className="mt-3 flex flex-wrap items-center gap-3"
          role="group"
          aria-label="Working days"
        >
          {WEEK_DAYS.map((d) => (
            <label key={d} className="flex items-center gap-1.5 text-sm">
              <input
                type="checkbox"
                disabled={!canEdit}
                checked={s.business_days.includes(d)}
                onChange={() =>
                  update({
                    business_days: s.business_days.includes(d)
                      ? s.business_days.filter((x) => x !== d)
                      : [...s.business_days, d],
                  })
                }
              />
              {DAY_LABELS[d]}
            </label>
          ))}
        </div>
        <div className="mt-3 grid gap-3 sm:grid-cols-3">
          <label className={LABEL}>
            Start
            <Input
              disabled={!canEdit}
              value={s.business_start}
              placeholder="09:00"
              onChange={(e) => update({ business_start: e.target.value })}
            />
          </label>
          <label className={LABEL}>
            End
            <Input
              disabled={!canEdit}
              value={s.business_end}
              placeholder="18:00"
              onChange={(e) => update({ business_end: e.target.value })}
            />
          </label>
          <label className={LABEL}>
            Fallback time zone
            <Input
              disabled={!canEdit}
              value={s.business_timezone}
              placeholder="Asia/Kolkata"
              onChange={(e) => update({ business_timezone: e.target.value })}
            />
          </label>
        </div>
      </section>

      <section className={CARD} aria-labelledby="pc-network">
        <h2 id="pc-network" className="mt-0 text-[15px] font-semibold">
          Corporate network
        </h2>
        <p className={NOTE}>
          A device is on the corporate network when one of its addresses is in a
          subnet below, one of its DNS search suffixes is listed, or an
          interface whose name starts with a VPN prefix is up. A subnet&apos;s
          site and country are where a location condition places the device.
        </p>
        {s.corporate_subnets.map((sn, i) => (
          <div
            key={i}
            className="mt-3 grid gap-2 sm:grid-cols-[2fr_2fr_1fr_auto]"
            role="group"
            aria-label={`Subnet ${i + 1}`}
          >
            <Input
              aria-label="CIDR"
              disabled={!canEdit}
              value={sn.cidr}
              placeholder="10.20.0.0/16"
              onChange={(e) => setSubnet(i, { cidr: e.target.value })}
            />
            <Input
              aria-label="Site"
              disabled={!canEdit}
              value={sn.site ?? ""}
              placeholder="Pune"
              onChange={(e) => setSubnet(i, { site: e.target.value })}
            />
            <Input
              aria-label="Country"
              disabled={!canEdit}
              value={sn.country ?? ""}
              placeholder="IN"
              maxLength={2}
              onChange={(e) => setSubnet(i, { country: e.target.value })}
            />
            {canEdit ? (
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  update({
                    corporate_subnets: s.corporate_subnets.filter(
                      (_, j) => j !== i,
                    ),
                  })
                }
              >
                Remove
              </Button>
            ) : null}
          </div>
        ))}
        {canEdit ? (
          <Button
            type="button"
            variant="outline"
            className="mt-3"
            onClick={() =>
              update({
                corporate_subnets: [...s.corporate_subnets, { cidr: "" }],
              })
            }
          >
            Add a subnet
          </Button>
        ) : null}
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <label className={LABEL}>
            DNS suffixes
            <Input
              disabled={!canEdit}
              value={suffixes}
              placeholder="corp.example"
              onChange={(e) => setSuffixes(e.target.value)}
            />
          </label>
          <label className={LABEL}>
            VPN interface name prefixes
            <Input
              disabled={!canEdit}
              value={vpn}
              placeholder="utun, tun, wg"
              onChange={(e) => setVpn(e.target.value)}
            />
          </label>
        </div>
      </section>

      <section className={CARD} aria-labelledby="pc-sites">
        <h2 id="pc-sites" className="mt-0 text-[15px] font-semibold">
          Sites and compliance
        </h2>
        <p className={NOTE}>
          The country of each site a device record names, for location
          conditions on devices off the corporate subnets. And how recently a
          device must have installed a patch to count as patched.
        </p>
        {s.sites.map((site, i) => (
          <div
            key={i}
            className="mt-3 grid gap-2 sm:grid-cols-[3fr_1fr_auto]"
            role="group"
            aria-label={`Site ${i + 1}`}
          >
            <Input
              aria-label="Site name"
              disabled={!canEdit}
              value={site.name}
              onChange={(e) =>
                update({
                  sites: s.sites.map((x, j) =>
                    j === i ? { ...x, name: e.target.value } : x,
                  ),
                })
              }
            />
            <Input
              aria-label="Site country"
              disabled={!canEdit}
              value={site.country}
              maxLength={2}
              onChange={(e) =>
                update({
                  sites: s.sites.map((x, j) =>
                    j === i ? { ...x, country: e.target.value } : x,
                  ),
                })
              }
            />
            {canEdit ? (
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  update({ sites: s.sites.filter((_, j) => j !== i) })
                }
              >
                Remove
              </Button>
            ) : null}
          </div>
        ))}
        {canEdit ? (
          <Button
            type="button"
            variant="outline"
            className="mt-3"
            onClick={() =>
              update({ sites: [...s.sites, { name: "", country: "" }] })
            }
          >
            Add a site
          </Button>
        ) : null}
        <label className={`${LABEL} mt-3 block max-w-xs`}>
          Patched within (days)
          <Input
            type="number"
            min={1}
            max={365}
            disabled={!canEdit}
            value={s.patch_max_age_days}
            onChange={(e) =>
              update({ patch_max_age_days: Number(e.target.value) || 0 })
            }
          />
        </label>
      </section>

      {canEdit ? (
        <Button type="button" disabled={busy} onClick={() => void save()}>
          Save
        </Button>
      ) : null}
      {error ? <Notice tone="error">{error}</Notice> : null}
      {note ? <Notice tone="success">{note}</Notice> : null}
    </div>
  );
}
