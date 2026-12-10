import { useState } from "react";
import { api, type AVExclusionList } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Notice } from "./ui";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const OS_LABEL: Record<AVExclusionList["os"], string> = {
  windows: "Windows",
  darwin: "macOS",
  linux: "Linux",
};

const FILE_STEM: Record<AVExclusionList["os"], string> = {
  windows: "windows",
  darwin: "macos",
  linux: "linux",
};

/**
 * Rule 22: what an antivirus or EDR product should exclude so it and DSS One
 * do not slow or flag each other. The same list as docs/AV_EXCLUSIONS.md,
 * generated from one source that a test keeps in step with the installers.
 * Shown per OS, generic or in a product's own shape, with downloads.
 */
export function AVExclusionsCard({
  onUnauthenticated,
}: {
  onUnauthenticated?: () => void;
}) {
  const data = useAsync(() => api.avExclusions(), [], { onUnauthenticated });
  const [os, setOS] = useState<AVExclusionList["os"]>("windows");
  const [vendor, setVendor] = useState("generic");
  const list = data.data?.lists.find((l) => l.os === os);
  const v = list?.vendors.find((x) => x.id === vendor);
  return (
    <section
      className="mt-6 space-y-2 rounded-lg border p-4"
      aria-label="Antivirus and EDR exclusions"
    >
      <h2 className="text-base font-semibold">Antivirus and EDR exclusions</h2>
      <p className="text-sm text-muted-foreground">
        DSS One reads files as they are written, copied and uploaded. Add these
        to your antivirus or EDR so the two do not inspect each other's work.
        The list only excludes DSS One's own programs and folders, and never
        asks to switch a protection off. Devices report the security products
        they run, and a device whose Microsoft Defender lacks these exclusions
        shows a coverage gap.
      </p>
      {data.error && <Notice tone="error">{data.error}</Notice>}
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Select
          value={os}
          onValueChange={(v) => setOS(v as AVExclusionList["os"])}
        >
          <SelectTrigger size="sm" aria-label="Operating system">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {(["windows", "darwin", "linux"] as const).map((o) => (
              <SelectItem key={o} value={o}>
                {OS_LABEL[o]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={vendor} onValueChange={setVendor}>
          <SelectTrigger size="sm" aria-label="Security product">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="generic">Any product (plain list)</SelectItem>
            {(list?.vendors ?? []).map((x) => (
              <SelectItem key={x.id} value={x.id}>
                {x.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <a
          className="underline"
          href={`/api/v1/agent/av-exclusions/${FILE_STEM[os]}.json`}
        >
          Download JSON
        </a>
        <a
          className="underline"
          href={`/api/v1/agent/av-exclusions/${FILE_STEM[os]}.md`}
        >
          Download document
        </a>
      </div>
      {list && vendor === "generic" && (
        <div className="grid gap-2 text-sm md:grid-cols-2">
          {(
            [
              ["Folders (and everything below)", list.folders],
              ["Programs", list.binaries],
              ["Processes", list.processes],
              ["Services", list.services],
              ["Drivers and extensions", list.drivers ?? []],
            ] as const
          )
            .filter(([, items]) => items.length > 0)
            .map(([title, items]) => (
              <div key={title}>
                <h3 className="font-medium">{title}</h3>
                <ul>
                  {items.map((it) => (
                    <li key={it.path} title={it.why}>
                      <code>{it.path}</code>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
        </div>
      )}
      {list && v && (
        <div className="space-y-1 text-sm">
          <p>{v.where}</p>
          {v.notes && <p className="text-muted-foreground">{v.notes}</p>}
          <pre
            aria-label={`${v.name} entries`}
            className="overflow-x-auto rounded bg-muted p-2 text-xs"
          >
            {v.entries
              .map((e) =>
                v.id === "defender" ? e.value : `${e.kind}\t${e.value}`,
              )
              .join("\n")}
          </pre>
        </div>
      )}
      {list && (
        <p className="text-xs text-muted-foreground">
          List version {list.version}, content hash {list.sha256.slice(0, 12)}.
        </p>
      )}
    </section>
  );
}
