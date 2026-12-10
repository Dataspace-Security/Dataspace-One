import { request } from "./api";

/** One piece of docs/THREAT_MODEL.md, as internal/server/threatmodel reads it. */
export interface ThreatModelBlock {
  kind: "heading" | "paragraph" | "table" | "list" | "code";
  level?: number;
  text?: string;
  id?: string;
  header?: string[];
  rows?: string[][];
  items?: string[];
}

export interface ThreatModelDoc {
  title: string;
  blocks: ThreatModelBlock[];
}

export const threatModelApi = {
  get: () => request<ThreatModelDoc>("/api/v1/security/threat-model"),
};

/** A run of inline text: plain, `code`, **bold**, or a link. */
export type InlinePart =
  | { kind: "text"; text: string }
  | { kind: "code"; text: string }
  | { kind: "bold"; text: string }
  | { kind: "link"; text: string; href?: string };

/**
 * splitInline reads the inline markup the document uses. A link keeps its
 * address only when it is http(s); a repository path stays as its words.
 * Nothing here becomes HTML: the page renders each part as an element.
 */
export function splitInline(s: string): InlinePart[] {
  const out: InlinePart[] = [];
  const re = /`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\(([^)\s]+)\)/g;
  let last = 0;
  for (let m = re.exec(s); m; m = re.exec(s)) {
    if (m.index > last)
      out.push({ kind: "text", text: s.slice(last, m.index) });
    if (m[1] !== undefined) out.push({ kind: "code", text: m[1] });
    else if (m[2] !== undefined) out.push({ kind: "bold", text: m[2] });
    else {
      const target = m[4] ?? "";
      const href = /^https?:\/\//.test(target) ? target : undefined;
      out.push({ kind: "link", text: m[3] ?? "", href });
    }
    last = re.lastIndex;
  }
  if (last < s.length) out.push({ kind: "text", text: s.slice(last) });
  return out;
}
