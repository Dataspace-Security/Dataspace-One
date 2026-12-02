import { useEffect, useState } from "react";
import { Building2, ChevronRight } from "lucide-react";
import { Notice } from "./ui";
import { BlockSkeleton } from "./BlockSkeleton";
import { Button } from "@/components/ui/button";
import {
  googleChoiceError,
  googleSignInApi,
  type GoogleWorkspaceChoice,
} from "../lib/googleSignIn";

/**
 * After "Continue with Google", when the verified address belongs to more
 * than one workspace that allows Google sign-in: pick one. The server lists
 * only those, and checks the pick again before signing in.
 */
export function GoogleWorkspaceChooser({ onBack }: { onBack: () => void }) {
  const [data, setData] = useState<
    { email: string; workspaces: GoogleWorkspaceChoice[] } | undefined
  >();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<string | undefined>();

  useEffect(() => {
    let cancelled = false;
    googleSignInApi
      .choices()
      .then((d) => {
        if (!cancelled) setData(d);
      })
      .catch((err) => {
        if (!cancelled) setError(googleChoiceError(err));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const choose = async (slug: string) => {
    setBusy(slug);
    setError(undefined);
    try {
      const out = await googleSignInApi.choose(slug);
      window.location.assign(out.redirect_to || "/");
    } catch (err) {
      setError(googleChoiceError(err));
      setBusy(undefined);
    }
  };

  return (
    <div data-testid="google-chooser">
      {error ? <Notice>{error}</Notice> : null}
      {!data && !error ? (
        <BlockSkeleton label="Loading your workspaces" rows={2} />
      ) : null}
      {data ? (
        <>
          <p className="tile-note" style={{ marginBottom: 12 }}>
            {data.email} is a member of more than one workspace that allows
            Google sign-in. Choose where to go.
          </p>
          <div className="flex flex-col gap-2.5">
            {data.workspaces.map((w) => (
              <Button
                key={w.slug}
                type="button"
                variant="outline"
                className="h-[42px] w-full justify-between"
                disabled={busy !== undefined}
                onClick={() => void choose(w.slug)}
              >
                <span className="flex items-center gap-2.5">
                  <Building2 size={16} aria-hidden="true" />
                  {w.name}
                </span>
                <span className="flex items-center gap-1 text-muted-foreground">
                  {busy === w.slug ? "Signing in…" : w.slug}
                  <ChevronRight size={15} aria-hidden="true" />
                </span>
              </Button>
            ))}
          </div>
        </>
      ) : null}
      <Button
        type="button"
        variant="ghost"
        size="sm"
        className="mt-3 w-full"
        onClick={onBack}
      >
        Back to sign-in
      </Button>
    </div>
  );
}
