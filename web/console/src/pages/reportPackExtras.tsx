// gaps-p8, GC3: Report packs' preview sheet, file-retention dialog and
// format mark. The preview is built by the server from the same evaluation
// a pack would be built from; nothing is stored or sent.

import { useState } from "react";
import { FileSpreadsheet, FileText } from "lucide-react";
import { toast } from "sonner";
import {
  PACK_KEEP_CHOICES,
  reportPackExtrasApi,
  type ReportPackSettings,
} from "../lib/api-p8";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";

/** PDF (danger colour) or CSV · ZIP (ok colour), as History's Format
 *  column draws it. */
export function FormatMark({ format }: { format?: string }) {
  if (format === "csv_zip")
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-foreground-secondary">
        <FileSpreadsheet
          aria-hidden="true"
          className="size-4 text-tone-success-dot"
        />
        CSV · ZIP
      </span>
    );
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-foreground-secondary">
      <FileText aria-hidden="true" className="size-4 text-tone-danger-dot" />
      PDF
    </span>
  );
}

/** The format's words, for search and the facet. */
export function formatWord(format?: string): string {
  return format === "csv_zip" ? "CSV · ZIP" : "PDF";
}

/** What the next pack of one framework will contain, page by page. */
export function PreviewSheet({
  frameworkId,
  title,
  from,
  to,
  onClose,
}: {
  frameworkId: string;
  title: string;
  from: string;
  to: string;
  onClose: () => void;
}) {
  const pv = useAsync(
    () => reportPackExtrasApi.preview(frameworkId, from, to),
    [frameworkId, from, to],
  );
  return (
    <Sheet open onOpenChange={(o) => o || onClose()}>
      <SheetContent side="right" className="p-0 sm:max-w-[520px]">
        <SheetHeader className="border-b border-border">
          <SheetTitle>Preview · {title}</SheetTitle>
          <SheetDescription>
            What a pack generated now for {from} to {to} would contain. Nothing
            is saved or sent.
          </SheetDescription>
        </SheetHeader>
        <div className="flex flex-col gap-4 overflow-y-auto p-4">
          {pv.loading && !pv.data ? <BlockSkeleton rows={6} /> : null}
          {pv.error ? (
            <ErrorState
              what="the preview"
              hint={pv.error}
              onRetry={pv.reload}
            />
          ) : null}
          {pv.data ? (
            <>
              <p className="text-[13px] text-foreground-secondary">
                {pv.data.summary.total} controls: {pv.data.summary.satisfied}{" "}
                evidenced, {pv.data.summary.gaps} gap
                {pv.data.summary.gaps === 1 ? "" : "s"},{" "}
                {pv.data.summary.manual} need outside evidence
                {pv.data.summary.unknown > 0
                  ? `, ${pv.data.summary.unknown} could not be checked`
                  : ""}
                .{" "}
                {pv.data.recorded_days === 0
                  ? "No daily compliance record falls in this period yet, so the pack would say the statuses are as measured at generation."
                  : `${pv.data.recorded_days} daily ${pv.data.recorded_days === 1 ? "record falls" : "records fall"} in this period.`}
              </p>
              <ol className="m-0 flex list-none flex-col gap-3 p-0">
                {pv.data.pages.map((pg, i) => (
                  <li
                    key={pg.title}
                    className="rounded-lg border border-border bg-background"
                  >
                    <div className="flex items-center justify-between border-b border-border px-3 py-2">
                      <span className="text-[13px] font-semibold text-foreground">
                        {pg.title}
                      </span>
                      <span className="text-[12px] text-muted-foreground">
                        Section {i + 1}
                      </span>
                    </div>
                    <ul className="m-0 flex list-none flex-col gap-1 p-3 text-[12.5px] text-foreground-secondary">
                      {pg.lines.map((l, j) => (
                        <li key={j} className="[overflow-wrap:anywhere]">
                          {l}
                        </li>
                      ))}
                    </ul>
                  </li>
                ))}
              </ol>
              <div className="rounded-lg border border-border bg-background p-3 text-[12.5px] text-foreground-secondary">
                <div className="mb-1 font-semibold text-foreground">
                  The CSV pack holds
                </div>
                <span className="font-mono">
                  {pv.data.csv_files.join(" · ")}
                </span>
              </div>
            </>
          ) : null}
        </div>
      </SheetContent>
    </Sheet>
  );
}

const LINK_CHOICES = [1, 3, 7, 14, 30];

/** How long files are kept and how long an emailed link works. */
export function PackSettingsDialog({
  current,
  onClose,
  onSaved,
}: {
  current: ReportPackSettings;
  onClose: () => void;
  onSaved: (s: ReportPackSettings) => void;
}) {
  const [keep, setKeep] = useState(current.keep_days);
  const [link, setLink] = useState(current.link_days);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const save = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const s = await reportPackExtrasApi.setSettings({
        keep_days: keep,
        link_days: link,
      });
      toast.success("Report pack settings saved");
      onSaved(s);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open onOpenChange={(o) => o || onClose()}>
      <DialogContent className="sm:max-w-[440px]">
        <DialogHeader>
          <DialogTitle>Pack files and links</DialogTitle>
          <DialogDescription>
            Older files are deleted by the nightly run, except while a legal
            hold is in force.
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="pack-keep">Keep generated files for</Label>
            <Select
              value={String(keep)}
              onValueChange={(v) => setKeep(Number(v))}
            >
              <SelectTrigger id="pack-keep" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {PACK_KEEP_CHOICES.map((c) => (
                  <SelectItem key={c.days} value={String(c.days)}>
                    {c.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="pack-link">Emailed links stop working after</Label>
            <Select
              value={String(link)}
              onValueChange={(v) => setLink(Number(v))}
            >
              <SelectTrigger id="pack-link" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {LINK_CHOICES.map((d) => (
                  <SelectItem key={d} value={String(d)}>
                    {d} {d === 1 ? "day" : "days"}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {error ? (
            <p role="alert" className="text-[13px] text-destructive-text">
              {error}
            </p>
          ) : null}
        </div>
        <DialogFooter>
          <Button variant="outline" intent="neutral" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={save} disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
