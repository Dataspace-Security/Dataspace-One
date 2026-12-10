import { useEffect, useState } from "react";
import { api, ApiError, thisMonth } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/**
 * PRD 45, a partner admin's branding: the name, support contacts and logo
 * its customers see on a "managed by" line. The logo is stored and served by
 * this server, PNG or JPEG, at most 64 KB.
 */
export function PartnerBrandingSection({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.partnerBranding(), [], {
    onUnauthenticated,
  });
  const [form, setForm] = useState({
    display_name: "",
    support_email: "",
    support_url: "",
    support_phone: "",
  });
  const [error, setError] = useState<string>();
  const [note, setNote] = useState<string>();
  const [logoKey, setLogoKey] = useState(0);

  useEffect(() => {
    const b = current.data;
    if (b)
      setForm({
        display_name: b.display_name ?? "",
        support_email: b.support_email ?? "",
        support_url: b.support_url ?? "",
        support_phone: b.support_phone ?? "",
      });
  }, [current.data]);

  const run = async (fn: () => Promise<unknown>, done: string) => {
    setError(undefined);
    setNote(undefined);
    try {
      await fn();
      setNote(done);
      current.reload();
      setLogoKey((k) => k + 1);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not save.");
    }
  };

  const field = (
    key: keyof typeof form,
    label: string,
    placeholder: string,
  ) => (
    <label className="flex flex-col text-sm">
      {label}
      <input
        className="rounded border px-2 py-1"
        value={form[key]}
        placeholder={placeholder}
        onChange={(e) => setForm({ ...form, [key]: e.target.value })}
      />
    </label>
  );

  return (
    <section className="space-y-3">
      <h2 className="text-base font-semibold">Branding</h2>
      <p className="text-sm text-muted-foreground">
        What your customers see: "Managed by" your name, with how to reach your
        support.
      </p>
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}
      <div className="grid gap-3 md:grid-cols-2">
        {field(
          "display_name",
          "Name shown to customers",
          "Acme Managed Security",
        )}
        {field("support_email", "Support email", "soc@acme.example")}
        {field(
          "support_url",
          "Support page (https)",
          "https://acme.example/support",
        )}
        {field("support_phone", "Support phone", "+91 22 0000 0000")}
      </div>
      <Button
        onClick={() =>
          void run(() => api.savePartnerBranding(form), "Branding saved.")
        }
      >
        Save branding
      </Button>
      <div className="flex items-center gap-3 text-sm">
        {current.data?.has_logo && current.data.partner_id && (
          <img
            key={logoKey}
            alt="Your logo"
            className="h-8 w-auto rounded border"
            src={`/api/v1/partner-logo/${encodeURIComponent(current.data.partner_id)}?v=${logoKey}`}
          />
        )}
        <label className="flex flex-wrap items-center gap-2">
          <span>Logo (PNG or JPEG, up to 64 KB)</span>
          <Input
            type="file"
            accept="image/png,image/jpeg"
            aria-label="Logo"
            className="max-w-xs"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void run(() => api.uploadPartnerLogo(f), "Logo saved.");
            }}
          />
        </label>
        {current.data?.has_logo && (
          <Button
            size="sm"
            variant="ghost"
            onClick={() =>
              void run(() => api.removePartnerLogo(), "Logo removed.")
            }
          >
            Remove logo
          </Button>
        )}
      </div>
    </section>
  );
}

/**
 * PRD 45, metered usage for billing: per customer per month, from a reading
 * taken every hour that keeps each day's peak.
 */
export function PartnerUsageSection({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [month, setMonth] = useState(thisMonth());
  const usage = useAsync(() => api.partnerUsage(month), [month], {
    onUnauthenticated,
  });
  const rows = usage.data?.customers ?? [];
  return (
    <section className="space-y-3">
      <h2 className="text-base font-semibold">Usage</h2>
      <div className="flex items-center gap-3 text-sm">
        <label className="flex items-center gap-2">
          Month
          <input
            type="month"
            value={month}
            onChange={(e) => e.target.value && setMonth(e.target.value)}
          />
        </label>
        <a
          className="underline"
          href={`/api/v1/partner/usage?month=${encodeURIComponent(month)}&format=csv`}
        >
          Download CSV
        </a>
      </div>
      {usage.error && <Notice>{usage.error}</Notice>}
      {usage.data && rows.length === 0 && (
        <p className="text-sm text-muted-foreground">
          Nothing metered for {month} yet.
        </p>
      )}
      {rows.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Customer</th>
              <th className="text-right">Days metered</th>
              <th className="text-right">Peak devices</th>
              <th className="text-right">Average devices</th>
              <th className="text-right">Device-days</th>
              <th className="text-right">Peak patch endpoints</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((u) => (
              <tr key={u.customer_id} className="border-t">
                <td>{u.customer_name}</td>
                <td className="text-right">{u.days_metered}</td>
                <td className="text-right">{u.peak_devices}</td>
                <td className="text-right">{u.average_devices}</td>
                <td className="text-right">{u.device_days}</td>
                <td className="text-right">{u.peak_patch_endpoints}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
