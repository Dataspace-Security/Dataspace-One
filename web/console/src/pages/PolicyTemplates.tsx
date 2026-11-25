import { useState } from "react";
import { Link } from "react-router-dom";
import { LayoutTemplate } from "lucide-react";
import {
  api,
  policyApi,
  type PolicyTemplate,
  type SessionInfo,
  type TemplatePack,
} from "../lib/api";
import { nextEvalOrder, templateEditorState, verdictBadge } from "../lib/templates";
import { useAsync } from "../lib/useAsync";
import { Loading, Notice, PageHead } from "../components/ui";
import { Badge } from "@/components/ui/badge";
import {
  PolicyEditor,
  type EditorState,
} from "./PolicyEditor";

/**
 * The template gallery: a ready-made policy per common case, grouped into
 * packs by use case, the DPDP Act 2023 pack first.
 *
 * The catalogue lives on the server (GET /api/v1/policy-templates, with a
 * country filter -- India first, which is the market the DPDP pack is
 * written for), and a card is a pre-fill, not a publish: one click opens
 * the policy editor with the rule behind the card, in Simulate, where the
 * administrator reads what it would have done against the fleet's own
 * history before deciding. Nothing the gallery does reaches a device;
 * publishing is still the Policies page's act.
 */
export function PolicyTemplates({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [country, setCountry] = useState("");
  const templates = useAsync(
    () => policyApi.templates(country || undefined),
    [country],
    { onUnauthenticated },
  );
  // The gallery's eval order sits behind the tenant's own policies, so a
  // card that opens at order 100 does not tie one that already sits there.
  const policies = useAsync(() => api.policies(), [], {
    onUnauthenticated,
  });

  const [opened, setOpened] = useState<EditorState | undefined>();

  const open = (tpl: PolicyTemplate) => {
    setOpened(
      templateEditorState(
        tpl,
        // The gallery's order sits behind the tenant's own policies, so a
        // card that opens at 100 does not tie one that already sits there.
        nextEvalOrder(policies.data ?? []),
      ),
    );
  };

  const isAdmin = session.role === "owner" || session.role === "admin";
  const packs: TemplatePack[] = templates.data?.packs ?? [];
  const countries = templates.data?.countries ?? [];
  // The card count is the server's own: the gallery never recomputes a
  // number the catalogue already reports.
  const count = templates.data?.count ?? 0;

  return (
    <>
      <PageHead
        title="Policy templates"
        subtitle={`${count} ready-made policies, grouped by what they protect. Pick one: it opens in the editor, in Simulate, changed to fit your data. Nothing is published until you say so.`}
      />

      {!isAdmin ? (
        <Notice tone="warning">
          Opening a template is for everyone; saving the policy it pre-fills
          needs an admin role.
        </Notice>
      ) : null}

      {countries.length > 0 ? (
        <div className="filters" style={{ marginBottom: 16 }}>
          <label htmlFor="tpl-country" className="eyebrow">
            Market
          </label>
          <select
            id="tpl-country"
            className="select"
            value={country}
            onChange={(e) => setCountry(e.target.value)}
            style={{ width: 180 }}
          >
            <option value="">All markets</option>
            {countries.map((c) => (
              <option key={c} value={c}>
                {c.charAt(0).toUpperCase() + c.slice(1)}
              </option>
            ))}
          </select>
        </div>
      ) : null}

      {templates.error ? (
        <Notice>{templates.error}</Notice>
      ) : opened ? (
        <div>
          <PolicyEditor
            initial={opened}
            onSaved={() => {
              setOpened(undefined);
              policies.reload();
            }}
            onCancel={() => setOpened(undefined)}
          />
          <p className="tile-note">
            The policy was created in Simulate. Watch it on the{" "}
            <Link to="/policies">Policies</Link> page, then publish it when
            its evidence looks right.
          </p>
        </div>
      ) : templates.loading && !templates.data ? (
        <Loading />
      ) : (
        <>
          {packs.map((pack) => (
            <section key={pack.id} style={{ marginBottom: 24 }}>
              <div className="pack-head" style={{ marginBottom: 10 }}>
                <h2
                  className="card-title"
                  style={{ margin: 0, fontSize: 16 }}
                >
                  <LayoutTemplate size={16} aria-hidden="true" />
                  {pack.label}
                  {pack.country ? (
                    <Badge className="badge" data-tone="neutral" title={`Written for ${pack.country}`}>
                      <span className="badge-dot" aria-hidden="true" />
                      {pack.country}
                    </Badge>
                  ) : null}
                </h2>
                <p className="tile-note" style={{ margin: "4px 0 0" }}>
                  {pack.blurb} · {pack.count} {pack.count === 1 ? "start" : "starts"}
                </p>
              </div>
              <div className="template-grid">
                {pack.templates.map((tpl) => (
                  <TemplateCard
                    key={tpl.id}
                    tpl={tpl}
                    onOpen={() => open(tpl)}
                    disabled={opened !== undefined}
                  />
                ))}
              </div>
            </section>
          ))}
          {packs.length === 0 ? (
            <Notice tone="warning">
              No template is written for this market yet. The whole catalogue
              is one select away: All markets.
            </Notice>
          ) : null}
        </>
      )}
    </>
  );
}

/** One card: the sentence, the badge, and the click that opens the editor. */
function TemplateCard({
  tpl,
  onOpen,
  disabled,
}: {
  tpl: PolicyTemplate;
  onOpen: () => void;
  disabled: boolean;
}) {
  const tone =
    // Block is danger, warn is warning, record is neutral (C3): recording
    // changes nothing for the user, so it is not coloured as an action.
    tpl.verdict === "block" ? "critical" : tpl.verdict === "warn" ? "warning" : "neutral";
  return (
    <button
      type="button"
      className="card template-card"
      onClick={onOpen}
      disabled={disabled}
      aria-label={`${tpl.title}: ${verdictBadge(tpl.verdict)}`}
    >
      <div className="template-card-head">
        <span className="template-card-title">{tpl.title}</span>
        <Badge
          className="badge"
          data-tone={tone}
          title={`Once in force, this rule will ${
            tpl.verdict === "block" ? "stop" : tpl.verdict === "warn" ? "warn on" : "record"
          } ${tpl.title.toLowerCase()}`}
        >
          <span className="badge-dot" aria-hidden="true" />
          {verdictBadge(tpl.verdict)}
        </Badge>
      </div>
      <span className="template-card-sentence">{tpl.sentence}</span>
      <span className="tile-note template-card-then">
        Opens in the editor, in Simulate — then it is yours to change.
      </span>
    </button>
  );
}
