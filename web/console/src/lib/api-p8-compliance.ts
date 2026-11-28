// gaps-p8: compliance control owners and outside evidence (GB9), and the
// report-pack extras (GC3): CSV/ZIP format, preview, contents, link delivery
// and file retention. Merged into api-p8.ts with the rest of the package.

import { request, type ControlStatus } from "./api";

/** The member who answers for one control. */
export interface ControlOwner {
  framework_id: string;
  control_ref: string;
  owner_id: string;
  owner_email: string;
  owner_name?: string;
  assigned_at: string;
  assigned_by_email?: string;
}

/** One uploaded outside-evidence document (never its content). */
export interface ControlEvidenceDoc {
  id: string;
  framework_id: string;
  control_ref: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  note?: string;
  uploaded_at: string;
  uploaded_by_email?: string;
}

export interface ComplianceExtras {
  owners: ControlOwner[];
  evidence: ControlEvidenceDoc[];
  limits: { max_bytes: number; extensions: string[] };
}

/** The key the console joins owners and documents to controls on. */
export function controlKey(frameworkId: string, ref: string): string {
  return `${frameworkId}\u0000${ref}`;
}

export const complianceExtrasApi = {
  get: () => request<ComplianceExtras>("/api/v1/compliance/extras"),

  /** Assigns (ownerId) or clears (null) a control's owner. */
  setOwner: (frameworkId: string, ref: string, ownerId: string | null) =>
    request<{ owner: ControlOwner | null }>("/api/v1/compliance/control-owner", {
      method: "PUT",
      body: JSON.stringify({ framework_id: frameworkId, ref, owner_id: ownerId }),
    }),

  /** Uploads one document; the body is the file itself. */
  upload: (frameworkId: string, ref: string, file: File, note = "") => {
    const q = new URLSearchParams({ framework: frameworkId, ref, filename: file.name });
    if (note.trim()) q.set("note", note.trim());
    return request<ControlEvidenceDoc>(`/api/v1/compliance/evidence?${q.toString()}`, {
      method: "POST",
      body: file,
      headers: { "Content-Type": file.type || "application/octet-stream" },
    });
  },

  remove: (id: string) =>
    request<void>(`/api/v1/compliance/evidence/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
};

/** Where a document downloads from (the download is audited). */
export function evidenceDownloadURL(id: string): string {
  return `/api/v1/compliance/evidence/${encodeURIComponent(id)}`;
}

/** The upload limits, checked in the browser before anything is sent;
 *  the server checks again. Returns the problem, or undefined. */
export function uploadProblem(
  file: File | undefined,
  limits: { max_bytes: number; extensions: string[] },
): string | undefined {
  if (!file) return "Choose a file.";
  const dot = file.name.lastIndexOf(".");
  const ext = dot >= 0 ? file.name.slice(dot).toLowerCase() : "";
  if (!limits.extensions.includes(ext))
    return "Only PDF, PNG, JPEG, DOCX, XLSX, TXT and CSV files can be uploaded.";
  if (file.size === 0) return "The file is empty.";
  if (file.size > limits.max_bytes)
    return `The file is larger than ${Math.round(limits.max_bytes / 1048576)} MB.`;
  return undefined;
}

// --- Report packs (GC3) -----------------------------------------------------

export type PackFormat = "pdf" | "csv_zip";

/** One line of a framework's "What's included". */
export interface PackContentItem {
  ref: string;
  title: string;
  status: ControlStatus;
  covered: boolean;
  outside_docs?: number;
}

export interface PackPreview {
  framework_id: string;
  framework_name: string;
  authority: string;
  from: string;
  to: string;
  recorded_days: number;
  summary: { total: number; satisfied: number; gaps: number; manual: number; unknown: number };
  pages: { title: string; lines: string[] }[];
  contents: PackContentItem[];
  csv_files: string[];
}

export interface ReportPackSettings {
  keep_days: number;
  link_days: number;
  updated_at?: string;
  updated_by_email?: string;
}

export interface ReportPackLink {
  id: string;
  pack_id: string;
  recipient: string;
  created_at: string;
  expires_at: string;
  downloads: number;
  last_download_at?: string;
}

export const reportPackExtrasApi = {
  preview: (frameworkId: string, from?: string, to?: string) => {
    const q = new URLSearchParams({ framework: frameworkId });
    if (from) q.set("from", from);
    if (to) q.set("to", to);
    return request<PackPreview>(`/api/v1/report-packs/preview?${q.toString()}`);
  },
  settings: () => request<ReportPackSettings>("/api/v1/report-packs/settings"),
  setSettings: (s: { keep_days: number; link_days: number }) =>
    request<ReportPackSettings>("/api/v1/report-packs/settings", {
      method: "PUT",
      body: JSON.stringify(s),
    }),
  links: () =>
    request<{ links: ReportPackLink[] }>("/api/v1/report-packs/links").then((r) => r.links ?? []),
};

/** The keep-for choices the server accepts, in days. */
export const PACK_KEEP_CHOICES: { days: number; label: string }[] = [
  { days: 90, label: "90 days" },
  { days: 365, label: "1 year" },
  { days: 1095, label: "3 years" },
  { days: 2555, label: "7 years" },
];

/** "Files are kept for 3 years" from the setting. */
export function keepLabel(days: number): string {
  return PACK_KEEP_CHOICES.find((c) => c.days === days)?.label ?? `${days} days`;
}

/** Where any pack file downloads from, whatever its format. */
export function packFileURL(id: string): string {
  return `/api/v1/report-packs/${encodeURIComponent(id)}/file`;
}
