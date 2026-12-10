import { useState } from "react";
import { request, ApiError } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

// Containers and cloud (PRD 7.17, 7.18, 14, 36): one page that answers
// "what runs, what is vulnerable in it, is it allowed in production, and
// what updates are the provider's to apply". Connections and policies are
// made through the API (docs/PATCH_MANAGEMENT_SPEC.md and the API
// reference); this page reads, and runs the reads.

type Summary = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  kev: number;
  worst?: string;
};

type Image = {
  ref: string;
  digest: string;
  source: string;
  tags: string[];
  signature: string;
  summary: Summary;
  scanned_at?: string;
  scan_error?: string;
  production_allowed: boolean;
  reasons?: string[];
};

type Recommendation = {
  image: string;
  current: string;
  suggest: string;
  reason: string;
  fewer: number;
};
type Remediation = {
  id: string;
  ref: string;
  cve: string;
  status: string;
  opened_digest: string;
  resolved_digest?: string;
};
type Readiness = {
  ready: boolean;
  target: string;
  issues: { severity: string; kind: string; subject: string; detail: string }[];
};
type Cluster = {
  id: string;
  name: string;
  api_url: string;
  write_enabled: boolean;
  last_read_at?: string;
  last_error?: string;
  inventory?: {
    version: string;
    nodes: { name: string; device_id?: string }[];
    addons: { kind: string; name: string; version: string }[];
    readiness: Readiness;
  };
};
type Managed = {
  provider: string;
  resource_id: string;
  kind: string;
  name: string;
  region: string;
  data: {
    version: string;
    engine?: string;
    note?: string;
    pending: { action: string; description?: string; applicable: boolean }[];
  };
};

const short = (d: string) => d.replace("sha256:", "").slice(0, 12);

export function total(s: Summary | undefined): number {
  if (!s) return 0;
  return (
    (s.critical ?? 0) +
    (s.high ?? 0) +
    (s.medium ?? 0) +
    (s.low ?? 0) +
    (s.unknown ?? 0)
  );
}

export function ContainersCloud({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const images = useAsync(
    () => request<{ images: Image[] }>("/api/v1/containers/images"),
    [],
    { onUnauthenticated },
  );
  const recs = useAsync(
    () =>
      request<{ recommendations: Recommendation[] }>(
        "/api/v1/containers/recommendations",
      ),
    [],
    { onUnauthenticated },
  );
  const rems = useAsync(
    () =>
      request<{ remediations: Remediation[] }>(
        "/api/v1/containers/remediations",
      ),
    [],
    { onUnauthenticated },
  );
  const clusters = useAsync(
    () => request<{ clusters: Cluster[] }>("/api/v1/k8s/clusters"),
    [],
    { onUnauthenticated },
  );
  const managed = useAsync(
    () => request<{ services: Managed[] }>("/api/v1/cloud/managed"),
    [],
    { onUnauthenticated },
  );
  const [note, setNote] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();

  const readCluster = async (id: string) => {
    setError(undefined);
    setNote(undefined);
    try {
      const out = await request<{
        remediations_opened: number;
        remediations_resolved: number;
      }>(`/api/v1/k8s/clusters/${id}/read`, { method: "POST" });
      setNote(
        `Cluster read. ${out.remediations_opened} rebuilds opened, ${out.remediations_resolved} closed.`,
      );
      clusters.reload();
      rems.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The read failed.");
    }
  };

  return (
    <div className="space-y-8">
      <PageHeader
        title="Containers and cloud"
        description="Image vulnerabilities read from each image's package database (images are never run), signatures, production promotion, Kubernetes readiness, and updates your cloud provider applies. A running container is never patched in place: rebuild the image and roll it out."
      />
      {error ? <Notice tone="error">{error}</Notice> : null}
      {note ? <Notice tone="info">{note}</Notice> : null}

      <section aria-labelledby="images-h" className="space-y-2">
        <h2 id="images-h" className="text-base font-semibold">
          Images
        </h2>
        {images.data && images.data.images.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No images scanned yet. Connect a registry and scan, or upload an
            SBOM.
          </p>
        ) : null}
        {images.data && images.data.images.length > 0 ? (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Image</th>
                <th>Digest</th>
                <th>Findings</th>
                <th>Signature</th>
                <th>Production</th>
              </tr>
            </thead>
            <tbody>
              {images.data.images.map((im) => (
                <tr key={im.ref + im.digest}>
                  <td>
                    {im.ref}
                    {im.tags.length ? `:${im.tags.join(", ")}` : ""}
                    {im.source === "sbom" ? " (from SBOM)" : ""}
                  </td>
                  <td>
                    <a
                      href={`/api/v1/containers/images/sbom?ref=${encodeURIComponent(im.ref)}&digest=${encodeURIComponent(im.digest)}`}
                      title="Download the CycloneDX SBOM"
                    >
                      {short(im.digest)}
                    </a>
                  </td>
                  <td>
                    {im.scan_error
                      ? `not read: ${im.scan_error}`
                      : `${total(im.summary)}${im.summary?.worst ? ` (worst ${im.summary.worst})` : ""}${im.summary?.kev ? `, ${im.summary.kev} known exploited` : ""}`}
                  </td>
                  <td>{im.signature || "not checked"}</td>
                  <td title={im.reasons?.join("; ")}>
                    {im.production_allowed ? "allowed" : "not allowed"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </section>

      {recs.data && recs.data.recommendations.length > 0 ? (
        <section aria-labelledby="recs-h" className="space-y-2">
          <h2 id="recs-h" className="text-base font-semibold">
            Base-image advice
          </h2>
          <ul className="list-disc pl-5 text-sm">
            {recs.data.recommendations.map((r) => (
              <li key={r.image + r.suggest}>
                {r.image}: move from {r.current} to {r.suggest} -- {r.reason} (
                {r.fewer} fewer).
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <section aria-labelledby="rem-h" className="space-y-2">
        <h2 id="rem-h" className="text-base font-semibold">
          Rebuilds needed
        </h2>
        {rems.data &&
        rems.data.remediations.filter((r) => r.status === "rebuild_needed")
          .length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No running image has an open finding.
          </p>
        ) : null}
        <ul className="list-disc pl-5 text-sm">
          {(rems.data?.remediations ?? []).map((r) => (
            <li key={r.id}>
              {r.ref} {r.cve}:{" "}
              {r.status === "rebuild_needed"
                ? `rebuild needed (running ${short(r.opened_digest)})`
                : `resolved by ${short(r.resolved_digest ?? "")}`}
            </li>
          ))}
        </ul>
      </section>

      <section aria-labelledby="k8s-h" className="space-y-2">
        <h2 id="k8s-h" className="text-base font-semibold">
          Kubernetes clusters
        </h2>
        {clusters.data && clusters.data.clusters.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No cluster is connected.
          </p>
        ) : null}
        {(clusters.data?.clusters ?? []).map((c) => {
          const inv = c.inventory;
          const blockers =
            inv?.readiness.issues.filter((i) => i.severity === "blocker") ?? [];
          return (
            <div key={c.id} className="rounded-md border p-3 text-sm">
              <div className="flex items-center justify-between">
                <strong>{c.name}</strong>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void readCluster(c.id)}
                >
                  Read now
                </Button>
              </div>
              <p>
                {inv
                  ? `Kubernetes ${inv.version}, ${inv.nodes.length} nodes (${inv.nodes.filter((n) => n.device_id).length} running the agent).`
                  : "Not read yet."}{" "}
                {c.write_enabled ? "Maintenance writes allowed." : "Read-only."}
                {c.last_error ? ` Last error: ${c.last_error}` : ""}
              </p>
              {inv ? (
                <p>
                  Upgrade to {inv.readiness.target}:{" "}
                  {inv.readiness.ready
                    ? "ready"
                    : `${blockers.length} blocker(s)`}
                  {blockers.length
                    ? ` -- ${blockers.map((b) => `${b.subject}: ${b.detail}`).join("; ")}`
                    : ""}
                </p>
              ) : null}
              {inv && inv.addons.length ? (
                <p>
                  Add-ons:{" "}
                  {inv.addons
                    .map((a) => `${a.name} ${a.version}`.trim())
                    .join(", ")}
                </p>
              ) : null}
            </div>
          );
        })}
      </section>

      <section aria-labelledby="managed-h" className="space-y-2">
        <h2 id="managed-h" className="text-base font-semibold">
          Provider-managed updates
        </h2>
        <p className="text-sm text-muted-foreground">
          Managed databases and Kubernetes your cloud provider updates. These
          are not endpoint packages; applying one now needs a second person's
          approval.
        </p>
        {managed.data && managed.data.services.length === 0 ? (
          <p className="text-sm text-muted-foreground">Nothing read yet.</p>
        ) : null}
        <ul className="list-disc pl-5 text-sm">
          {(managed.data?.services ?? []).map((m) => (
            <li key={m.provider + m.resource_id}>
              {m.provider.toUpperCase()} {m.kind} {m.name} ({m.region}):{" "}
              {m.data.engine ? `${m.data.engine} ` : ""}
              {m.data.version}
              {m.data.pending.length
                ? ` -- pending: ${m.data.pending.map((p) => p.action).join(", ")}`
                : " -- nothing pending"}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
