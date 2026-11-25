import { useState } from "react";
import { Link } from "react-router-dom";
import type { SessionInfo } from "../lib/api";
import {
  DESTINATION_KINDS,
  SUGGESTED_GROUPS,
  destinationsApi,
  parseDomains,
  slugFor,
  type DestinationGroup,
  type DestinationGroupInput,
  type DestinationTest,
} from "../lib/destinations";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  PageHead,
} from "../components/ui";

/**
 * Destinations: named lists of websites and services ("GenAI services",
 * "Personal webmail") that many policies name instead of each repeating ten
 * domains. A list is expanded into every policy that names it at the next
 * publish, so maintaining it here keeps every rule current. The URL tester
 * answers "would my lists catch this address?" with the same host matcher
 * the endpoint runs.
 */
export function Destinations({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const groups = useAsync(() => destinationsApi.list(), [], {
    onUnauthenticated,
  });
  const [editing, setEditing] = useState<DestinationGroupInput | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const canEdit = session.role === "owner" || session.role === "admin";

  const save = async (g: DestinationGroupInput) => {
    setBusy(true);
    setError(undefined);
    try {
      await destinationsApi.put(g);
      setEditing(undefined);
      setNote(
        `Saved "${g.name}". Policies that name it pick up the change at the next publish.`,
      );
      groups.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const remove = async (g: DestinationGroup) => {
    setError(undefined);
    try {
      await destinationsApi.remove(g.slug);
      setNote(`Deleted "${g.name}".`);
      groups.reload();
    } catch (err) {
      // The server refuses while an enabled policy still names the group.
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  if (groups.loading && !groups.data) return <Loading />;
  const list = groups.data ?? [];
  const missing = SUGGESTED_GROUPS.filter(
    (s) => !list.some((g) => g.slug === s.slug),
  );

  return (
    <>
      <PageHead
        title="Destinations"
        subtitle="Named lists of websites and services that policies can refer to, like GenAI services or personal webmail. Change a list here and every policy that names it follows at the next publish."
        actions={
          canEdit && !editing ? (
            <button
              type="button"
              className={buttonVariants({ variant: "default" })}
              onClick={() =>
                setEditing({
                  slug: "",
                  name: "",
                  domains: [],
                  kind: "",
                  account_kind: "mixed",
                })
              }
            >
              New list
            </button>
          ) : null
        }
      />
      {error ? <Notice>{error}</Notice> : null}
      {note ? <Notice tone="success">{note}</Notice> : null}
      {groups.error ? <Notice>{groups.error}</Notice> : null}

      {editing ? (
        <GroupForm
          initial={editing}
          isNew={!list.some((g) => g.slug === editing.slug)}
          busy={busy}
          onSave={save}
          onCancel={() => setEditing(undefined)}
        />
      ) : null}

      <UrlTester />

      {list.length === 0 ? (
        <EmptyState>
          No lists yet. Start from a suggestion below, or create your own with{" "}
          <strong>New list</strong>; then name it in a policy's "Where" step on
          the <Link to="/policies">Policies</Link> page.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Websites</th>
                <th>Whose account</th>
                <th>Updated</th>
                {canEdit ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {list.map((g) => (
                <tr key={g.slug}>
                  <td data-label="Name">
                    <strong>{g.name}</strong>
                    <div className="muted mono">{g.slug}</div>
                  </td>
                  <td data-label="Websites" className="cell-text">
                    {g.domains.slice(0, 4).join(", ")}
                    {g.domains.length > 4
                      ? ` and ${g.domains.length - 4} more`
                      : ""}
                  </td>
                  <td data-label="Whose account">{g.account_kind}</td>
                  <td data-label="Updated" className="muted">
                    {relativeTime(g.updated_at)}
                  </td>
                  {canEdit ? (
                    <td className="row-actions">
                      <button
                        type="button"
                        className={buttonVariants({ variant: "outline", size: "sm" })}
                        onClick={() =>
                          setEditing({
                            slug: g.slug,
                            name: g.name,
                            domains: g.domains,
                            kind: g.kind ?? "",
                            account_kind: g.account_kind,
                          })
                        }
                      >
                        Edit
                      </button>
                      <ConfirmButton
                        label="Delete"
                        armedLabel={`Delete ${g.name}`}
                        danger
                        onConfirm={() => remove(g)}
                      />
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {canEdit && missing.length > 0 ? (
        <section className="card" style={{ marginTop: 20 }}>
          <h2 className="card-title">Suggested lists</h2>
          <ul className="settings-links">
            {missing.map((s) => (
              <li key={s.slug} className="onboarding-row">
                <span className="onboarding-grow">
                  <strong>{s.name}</strong>{" "}
                  <span className="muted">{s.domains.join(", ")}</span>
                </span>
                <button
                  type="button"
                  className={buttonVariants({ variant: "outline", size: "sm" })}
                  disabled={busy}
                  onClick={() => save(s)}
                >
                  Add
                </button>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </>
  );
}

function GroupForm({
  initial,
  isNew,
  busy,
  onSave,
  onCancel,
}: {
  initial: DestinationGroupInput;
  isNew: boolean;
  busy: boolean;
  onSave: (g: DestinationGroupInput) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(initial.name);
  const [slug, setSlug] = useState(initial.slug);
  const [domains, setDomains] = useState(initial.domains.join("\n"));
  const [kind, setKind] = useState(initial.kind);
  const [account, setAccount] = useState(initial.account_kind);
  const effectiveSlug = isNew ? slug || slugFor(name) : initial.slug;
  const parsed = parseDomains(domains);

  return (
    <form
      className="card"
      style={{ marginBottom: 20 }}
      onSubmit={(e) => {
        e.preventDefault();
        onSave({
          slug: effectiveSlug,
          name: name.trim(),
          domains: parsed,
          kind,
          account_kind: account,
        });
      }}
    >
      <h2 className="card-title">
        {isNew ? "New list" : `Edit ${initial.name}`}
      </h2>
      <div className="field">
        <label htmlFor="dg-name">Name</label>
        <Input
          id="dg-name"
          value={name}
          required
          maxLength={80}
          onChange={(e) => setName(e.target.value)}
          placeholder="Personal webmail"
        />
      </div>
      {isNew ? (
        <div className="field">
          <label htmlFor="dg-slug">Name in policies</label>
          <Input
            id="dg-slug"
            className="input mono"
            value={slug}
            placeholder={slugFor(name) || "personal-webmail"}
            pattern="[a-z][a-z0-9_\-]{1,62}"
            title="Lowercase letters, digits, hyphen or underscore, starting with a letter"
            onChange={(e) => setSlug(e.target.value)}
          />
        </div>
      ) : null}
      <div className="field">
        <label htmlFor="dg-domains">Websites</label>
        <Textarea
          id="dg-domains"
          className="mono"
          rows={5}
          value={domains}
          onChange={(e) => setDomains(e.target.value)}
          placeholder={"mail.google.com\n*.dropbox.com"}
        />
        <p className="tile-note">
          One per line. <span className="mono">*.example.com</span> covers every
          subdomain and example.com itself. {parsed.length}{" "}
          {parsed.length === 1 ? "website" : "websites"}.
        </p>
      </div>
      <div className="onboarding-fields">
        <div className="field">
          <label htmlFor="dg-kind">Kind</label>
          <select
            id="dg-kind"
            className="input"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
          >
            {DESTINATION_KINDS.map((k) => (
              <option key={k.value} value={k.value}>
                {k.label}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="dg-account">Whose account</label>
          <Select
            value={account}
            onValueChange={(v) => setAccount(v)}
          >
            <SelectTrigger id="dg-account">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="mixed">
                Either
              </SelectItem>
              <SelectItem value="personal">
                Personal
              </SelectItem>
              <SelectItem value="corporate">
                The company's
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
      <div className="filters" style={{ marginBottom: 0 }}>
        <button
          className={buttonVariants({ variant: "default" })}
          disabled={busy || !name.trim() || parsed.length === 0}
        >
          {busy ? "Saving…" : "Save list"}
        </button>
        <button type="button" className={buttonVariants({ variant: "outline" })} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** "Would my lists catch this address?" */
function UrlTester() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<DestinationTest | undefined>();
  const [error, setError] = useState<string | undefined>();
  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(undefined);
    try {
      setResult(await destinationsApi.test(url.trim()));
    } catch (err) {
      setResult(undefined);
      setError(err instanceof Error ? err.message : "Could not test");
    }
  };
  const hits = result?.groups.filter((g) => g.matched) ?? [];
  return (
    <form className="card" style={{ marginBottom: 20 }} onSubmit={run}>
      <h2 className="card-title">Test an address</h2>
      <div className="onboarding-row">
        <Input
          className="input onboarding-grow"
          aria-label="Address to test"
          placeholder="https://drive.google.com/drive/my-drive"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        <button className={buttonVariants({ variant: "outline" })} disabled={!url.trim()}>
          Test
        </button>
      </div>
      {error ? <Notice>{error}</Notice> : null}
      {result ? (
        <p className="tile-note" role="status">
          <span className="mono">{result.host}</span>{" "}
          {hits.length === 0
            ? "is in none of your lists."
            : `is in ${hits
                .map(
                  (g) =>
                    `${g.name}${g.by_pattern?.length ? ` (by ${g.by_pattern.join(", ")})` : ""}`,
                )
                .join("; ")}.`}
        </p>
      ) : null}
    </form>
  );
}
