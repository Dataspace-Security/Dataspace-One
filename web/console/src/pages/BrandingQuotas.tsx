import { useEffect, useState } from "react";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { SessionInfo } from "../lib/api";
import { formatBytes } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { HEX_COLOR, platformApi } from "../lib/platformGaps";
import { applyBranding } from "../lib/branding";

function limitText(n: number | null, unit: (v: number) => string): string {
  return n === null || n === undefined ? "No limit" : unit(n);
}

/**
 * Settings › Branding and quotas (PRD 15).
 *
 * Branding: this workspace's own product name, colours and logo on its
 * console and on the prompts its people see on their devices (they get it
 * with the next policy publish). Quotas: the limits this workspace works
 * within and what it uses -- set by the platform in the hosted service.
 */
export function BrandingQuotas({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const canEdit = session.role === "owner" || session.role === "admin";
  const brand = useAsync(() => platformApi.branding(), [], {
    onUnauthenticated,
  });
  const quotas = useAsync(
    () =>
      canEdit || session.role === "auditor"
        ? platformApi.quotas()
        : Promise.resolve(undefined),
    [],
    { onUnauthenticated },
  );
  const [name, setName] = useState("");
  const [primary, setPrimary] = useState("");
  const [accent, setAccent] = useState("");
  const [message, setMessage] = useState<{
    tone: "error" | "success";
    text: string;
  }>();

  useEffect(() => {
    if (!brand.data) return;
    setName(brand.data.product_name);
    setPrimary(brand.data.primary_color);
    setAccent(brand.data.accent_color);
  }, [brand.data]);

  const badColor = [primary, accent].some(
    (c) => c !== "" && !HEX_COLOR.test(c),
  );
  const run = async (fn: () => Promise<string>) => {
    setMessage(undefined);
    try {
      setMessage({ tone: "success", text: await fn() });
      brand.reload();
    } catch (e) {
      setMessage({
        tone: "error",
        text: e instanceof Error ? e.message : "That did not work",
      });
    }
  };

  const q = quotas.data;
  return (
    <div className="space-y-4">
      <PageHeader
        title="Branding and quotas"
        description="How this workspace looks to its people, and the limits it works within."
      />
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      <section
        aria-labelledby="brand-title"
        className="rounded-lg border border-border bg-card p-5"
      >
        <h2 id="brand-title" className="text-[15px] font-semibold">
          Branding
        </h2>
        <p className="mb-3 text-[13px] text-foreground-secondary">
          Shown in this console and on the messages people see when a policy
          stops something on their device.
        </p>
        <div className="grid gap-3 lg:grid-cols-3">
          <label className="flex flex-col gap-1 text-[13px] font-medium">
            Product name
            <Input
              aria-label="Product name"
              value={name}
              maxLength={60}
              disabled={!canEdit}
              placeholder="DSS ONE"
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1 text-[13px] font-medium">
            Main colour
            <Input
              aria-label="Main colour"
              value={primary}
              disabled={!canEdit}
              placeholder="#1d4ed8"
              onChange={(e) => setPrimary(e.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1 text-[13px] font-medium">
            Accent colour
            <Input
              aria-label="Accent colour"
              value={accent}
              disabled={!canEdit}
              placeholder="#0f766e"
              onChange={(e) => setAccent(e.target.value)}
            />
          </label>
        </div>
        {badColor ? (
          <p role="alert" className="mt-2 text-[13px] text-tone-danger-fg">
            Write colours as #rrggbb.
          </p>
        ) : null}
        {canEdit ? (
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button
              disabled={badColor}
              onClick={() =>
                void run(async () => {
                  const b = await platformApi.saveBranding({
                    product_name: name.trim(),
                    primary_color: primary,
                    accent_color: accent,
                  });
                  applyBranding(b);
                  return "Saved. Devices show it after the next policy publish.";
                })
              }
            >
              Save branding
            </Button>
            <label className="flex flex-col gap-1.5 text-[13px]">
              <span>Logo (PNG or JPEG, up to 64 KB)</span>
              <Input
                type="file"
                aria-label="Logo"
                accept="image/png,image/jpeg"
                className="max-w-xs"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f)
                    void run(
                      async () => (
                        await platformApi.uploadLogo(f),
                        "Logo saved."
                      ),
                    );
                }}
              />
            </label>
            {brand.data?.has_logo ? (
              <Button
                variant="ghost"
                onClick={() =>
                  void run(
                    async () => (
                      await platformApi.removeLogo(),
                      "Logo removed."
                    ),
                  )
                }
              >
                Remove logo
              </Button>
            ) : null}
          </div>
        ) : null}
      </section>

      {q ? (
        <section
          aria-labelledby="quota-title"
          className="rounded-lg border border-border bg-card p-5"
        >
          <h2 id="quota-title" className="text-[15px] font-semibold">
            Quotas
          </h2>
          <p className="mb-3 text-[13px] text-foreground-secondary">
            {q.use.set_by_platform
              ? "Set by your service provider. Past a limit, the action is refused with a message naming it."
              : "Past a limit, the action is refused with a message naming it."}
          </p>
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Resource</th>
                <th>In use</th>
                <th>Limit</th>
              </tr>
            </thead>
            <tbody>
              <tr className="border-t">
                <td>Devices</td>
                <td>{q.use.devices}</td>
                <td>
                  {limitText(q.quotas.max_devices, (n) => `${n} devices`)}
                </td>
              </tr>
              <tr className="border-t">
                <td>API calls today (keys and OAuth clients)</td>
                <td>{q.use.api_calls_today}</td>
                <td>
                  {limitText(
                    q.quotas.max_api_calls_per_day,
                    (n) => `${n} a day`,
                  )}
                </td>
              </tr>
              <tr className="border-t">
                <td>Stored files (evidence and retrieved files)</td>
                <td>{formatBytes(q.use.storage_bytes)}</td>
                <td>{limitText(q.quotas.max_storage_bytes, formatBytes)}</td>
              </tr>
            </tbody>
          </table>
        </section>
      ) : null}
    </div>
  );
}
