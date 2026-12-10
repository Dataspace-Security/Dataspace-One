import { Fragment } from "react";
import {
  threatModelApi,
  splitInline,
  type ThreatModelBlock,
} from "../lib/threatModel";
import { useAsync } from "../lib/useAsync";
import { Loading, Notice } from "../components/ui";

/** Inline text with `code`, **bold** and links, rendered as elements. */
export function Inline({ text }: { text: string }) {
  return (
    <>
      {splitInline(text).map((p, i) => {
        switch (p.kind) {
          case "code":
            return (
              <code key={i} className="text-xs">
                {p.text}
              </code>
            );
          case "bold":
            return <strong key={i}>{p.text}</strong>;
          case "link":
            return p.href ? (
              <a
                key={i}
                href={p.href}
                target="_blank"
                rel="noreferrer noopener"
                className="underline"
              >
                {p.text}
              </a>
            ) : (
              <Fragment key={i}>{p.text}</Fragment>
            );
          default:
            return <Fragment key={i}>{p.text}</Fragment>;
        }
      })}
    </>
  );
}

function Block({ b }: { b: ThreatModelBlock }) {
  switch (b.kind) {
    case "heading": {
      const cls =
        b.level === 2
          ? "text-base font-semibold pt-4"
          : "text-sm font-semibold pt-2";
      return b.level === 2 ? (
        <h2 id={b.id} className={`${cls} scroll-mt-20`}>
          {b.text}
        </h2>
      ) : (
        <h3 id={b.id} className={`${cls} scroll-mt-20`}>
          {b.text}
        </h3>
      );
    }
    case "paragraph":
      return (
        <p className="text-sm">
          <Inline text={b.text ?? ""} />
        </p>
      );
    case "list":
      return (
        <ul className="list-disc pl-5 text-sm space-y-1">
          {(b.items ?? []).map((it, i) => (
            <li key={i}>
              <Inline text={it} />
            </li>
          ))}
        </ul>
      );
    case "code":
      return (
        <pre className="overflow-x-auto rounded border p-3 text-xs leading-tight">
          {b.text}
        </pre>
      );
    case "table":
      return (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                {(b.header ?? []).map((h, i) => (
                  <th key={i} className="align-bottom">
                    <Inline text={h} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {(b.rows ?? []).map((r, i) => (
                <tr key={i} className="border-t align-top">
                  {r.map((c, j) => (
                    <td key={j} className={j === 0 ? "font-medium" : undefined}>
                      <Inline text={c} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    default:
      return null;
  }
}

/**
 * Settings → Threat model: the platform's threat model, read-only. It is
 * docs/THREAT_MODEL.md as built into this server, the document engineering
 * keeps current in pull requests, so this page and the repository never
 * disagree. Owners, administrators and auditors, as for Security controls.
 */
export function ThreatModelPage({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const doc = useAsync(() => threatModelApi.get(), [], { onUnauthenticated });
  if (doc.loading && !doc.data) return <Loading />;
  if (doc.error && !doc.data) return <Notice>{doc.error}</Notice>;
  const d = doc.data;
  if (!d) return null;
  const sections = d.blocks.filter(
    (b) => b.kind === "heading" && b.level === 2,
  );
  return (
    <section className="space-y-3 max-w-6xl">
      <h1 className="text-lg font-semibold">{d.title}</h1>
      <p className="text-xs text-muted-foreground">
        Read-only. This is the threat model built into this version of the
        platform: each threat, the mitigation in the code, and the risk that
        remains. Engineering updates it with every change that touches a trust
        boundary.
      </p>
      {sections.length > 0 && (
        <nav
          aria-label="Sections"
          className="flex flex-wrap gap-x-4 gap-y-1 text-sm"
        >
          {sections.map((s) => (
            <a key={s.id} href={`#${s.id}`} className="underline">
              {s.text}
            </a>
          ))}
        </nav>
      )}
      {d.blocks.map((b, i) => (
        <Block key={i} b={b} />
      ))}
    </section>
  );
}
