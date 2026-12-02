// gaps-p8, GB9: the Compliance page's control owners and outside evidence.
//
// The live evaluation (api.compliance()) says what each control's status is;
// these are the two things beside it that people supply: who answers for the
// control, and the documents uploaded for controls the product cannot check.
// An uploaded document never changes a status -- nothing here checked it --
// so it is listed, and the page says so.

import { createContext, useContext, useMemo, useRef, useState } from "react";
import { Download, FileText, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";
import type { ComplianceControl, User } from "../lib/api";
import {
  complianceExtrasApi,
  controlKey,
  evidenceDownloadURL,
  uploadProblem,
  type ComplianceExtras,
  type ControlEvidenceDoc,
  type ControlOwner,
} from "../lib/api-p8";
import { formatBytes } from "../lib/format";
import { InfoTooltip } from "../components/InfoTooltip";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

export interface ControlExtrasState {
  extras?: ComplianceExtras;
  members: User[];
  canEdit: boolean;
  reload: () => void;
  owners: Map<string, ControlOwner>;
  docs: Map<string, ControlEvidenceDoc[]>;
}

const empty: ControlExtrasState = {
  members: [],
  canEdit: false,
  reload: () => {},
  owners: new Map(),
  docs: new Map(),
};

export const ControlExtrasContext = createContext<ControlExtrasState>(empty);

/** Builds the context value: owners and documents keyed by control. */
export function useControlExtrasState(
  extras: ComplianceExtras | undefined,
  members: User[],
  canEdit: boolean,
  reload: () => void,
): ControlExtrasState {
  return useMemo(() => {
    const owners = new Map<string, ControlOwner>();
    const docs = new Map<string, ControlEvidenceDoc[]>();
    for (const o of extras?.owners ?? [])
      owners.set(controlKey(o.framework_id, o.control_ref), o);
    for (const d of extras?.evidence ?? []) {
      const k = controlKey(d.framework_id, d.control_ref);
      docs.set(k, [...(docs.get(k) ?? []), d]);
    }
    return { extras, members, canEdit, reload, owners, docs };
  }, [extras, members, canEdit, reload]);
}

export function useControlExtras(): ControlExtrasState {
  return useContext(ControlExtrasContext);
}

/** How many of these manual controls have at least one document on file. */
export function manualWithDocs(
  frameworks: { id: string; controls: ComplianceControl[] }[],
  docs: Map<string, ControlEvidenceDoc[]>,
): number {
  let n = 0;
  for (const fw of frameworks)
    for (const c of fw.controls)
      if (
        c.status === "manual" &&
        (docs.get(controlKey(fw.id, c.ref))?.length ?? 0) > 0
      )
        n++;
  return n;
}

/** The Owner cell: the owner's address, or "—". Owners and admins click it
 *  to choose someone. */
export function OwnerCell({
  frameworkId,
  control,
}: {
  frameworkId: string;
  control: ComplianceControl;
}) {
  const { owners, canEdit } = useControlExtras();
  const [open, setOpen] = useState(false);
  const owner = owners.get(controlKey(frameworkId, control.ref));
  const text = owner ? owner.owner_email : "—";
  if (!canEdit)
    return (
      <span
        className="block truncate text-[13px] text-foreground-secondary"
        title={owner ? owner.owner_email : undefined}
        aria-label={owner ? undefined : "No owner assigned"}
      >
        {text}
      </span>
    );
  return (
    <>
      <InfoTooltip text="Who answers for this control; owners and admins can change it, and every change is in the audit log.">
        <button
          type="button"
          className="block max-w-full truncate rounded-sm text-left text-[13px] text-foreground-secondary hover:text-link hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          aria-label={
            owner
              ? `Owner ${owner.owner_email}, change`
              : `Assign an owner to ${control.title}`
          }
          onClick={() => setOpen(true)}
        >
          {text}
        </button>
      </InfoTooltip>
      {open ? (
        <OwnerDialog
          frameworkId={frameworkId}
          control={control}
          current={owner}
          onClose={() => setOpen(false)}
        />
      ) : null}
    </>
  );
}

const NONE = "__none__";

function OwnerDialog({
  frameworkId,
  control,
  current,
  onClose,
}: {
  frameworkId: string;
  control: ComplianceControl;
  current?: ControlOwner;
  onClose: () => void;
}) {
  const { members, reload } = useControlExtras();
  const [value, setValue] = useState(current?.owner_id ?? NONE);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();
  const people = members.filter((m) => !m.disabled);

  const save = async () => {
    setSaving(true);
    setError(undefined);
    try {
      await complianceExtrasApi.setOwner(
        frameworkId,
        control.ref,
        value === NONE ? null : value,
      );
      reload();
      toast.success(value === NONE ? "Owner cleared" : "Owner assigned");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save the owner");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => o || onClose()}>
      <DialogContent className="sm:max-w-[440px]">
        <DialogHeader>
          <DialogTitle>Owner</DialogTitle>
          <DialogDescription>
            {control.title} · {control.ref}
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-2">
          <Label htmlFor="control-owner">Who answers for this control</Label>
          <Select value={value} onValueChange={setValue}>
            <SelectTrigger id="control-owner" className="w-full">
              <SelectValue placeholder="No owner" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={NONE}>No owner</SelectItem>
              {people.map((m) => (
                <SelectItem key={m.id} value={m.id}>
                  {m.email}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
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
          <Button onClick={save} disabled={saving}>
            {saving ? "Saving…" : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** The documents on file for a manual control, as the Evidence cell shows
 *  them: a link-coloured button that opens the control's sheet listing them.
 *  Nothing when there are none. */
export function OutsideDocsLine({
  frameworkId,
  control,
  onOpen,
}: {
  frameworkId: string;
  control: ComplianceControl;
  onOpen: (c: ComplianceControl) => void;
}) {
  const { docs } = useControlExtras();
  const list = docs.get(controlKey(frameworkId, control.ref)) ?? [];
  if (control.status !== "manual" || list.length === 0) return null;
  return (
    <InfoTooltip text="Outside evidence on file; the product does not check it, so the control is not counted as evidenced. Opens the list.">
      <button
        type="button"
        onClick={() => onOpen(control)}
        className="mt-0.5 flex max-w-full items-center gap-1 truncate rounded-sm text-left text-[13px] font-medium text-link hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
      >
        <FileText aria-hidden="true" className="size-3.5 shrink-0" />
        <span className="truncate">
          {list.length === 1
            ? list[0]!.filename
            : `${list.length} documents on file`}
        </span>
      </button>
    </InfoTooltip>
  );
}

/** The green Upload button and its dialog, for owners and admins on a
 *  control the product cannot check. */
export function UploadButton({
  frameworkId,
  control,
  className,
}: {
  frameworkId: string;
  control: ComplianceControl;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <InfoTooltip text="Uploads a document for this control, such as the approved policy; PDF, image, Word, Excel or text, up to 10 MB.">
        <button
          type="button"
          className={buttonVariants({
            variant: "outline",
            intent: "approve",
            size: "sm",
            className,
          })}
          onClick={() => setOpen(true)}
        >
          <Upload aria-hidden="true" />
          Upload
        </button>
      </InfoTooltip>
      {open ? (
        <UploadDialog
          frameworkId={frameworkId}
          control={control}
          onClose={() => setOpen(false)}
        />
      ) : null}
    </>
  );
}

function UploadDialog({
  frameworkId,
  control,
  onClose,
}: {
  frameworkId: string;
  control: ComplianceControl;
  onClose: () => void;
}) {
  const { extras, reload } = useControlExtras();
  const limits = extras?.limits ?? {
    max_bytes: 10 << 20,
    extensions: [
      ".pdf",
      ".png",
      ".jpg",
      ".jpeg",
      ".docx",
      ".xlsx",
      ".txt",
      ".csv",
    ],
  };
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File>();
  const [note, setNote] = useState("");
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  const send = async () => {
    const problem = uploadProblem(file, limits);
    if (problem) {
      setError(problem);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const doc = await complianceExtrasApi.upload(
        frameworkId,
        control.ref,
        file!,
        note,
      );
      reload();
      toast.success(`${doc.filename} uploaded`);
      onClose();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not upload the file",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => o || onClose()}>
      <DialogContent className="sm:max-w-[480px]">
        <DialogHeader>
          <DialogTitle>Upload outside evidence</DialogTitle>
          <DialogDescription>
            {control.title} · {control.ref}
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="evidence-file">File</Label>
            <Input
              id="evidence-file"
              ref={input}
              type="file"
              accept={limits.extensions.join(",")}
              onChange={(e) => {
                setFile(e.target.files?.[0]);
                setError(undefined);
              }}
            />
            <p className="text-[12.5px] text-muted-foreground">
              PDF, PNG, JPEG, DOCX, XLSX, TXT or CSV, up to{" "}
              {Math.round(limits.max_bytes / 1048576)} MB. Kept in this
              workspace only.
            </p>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="evidence-note">Note (optional)</Label>
            <Input
              id="evidence-note"
              value={note}
              maxLength={500}
              placeholder="e.g. Approved by the board on 12 Oct 2026"
              onChange={(e) => setNote(e.target.value)}
            />
          </div>
          <p className="text-[12.5px] text-foreground-secondary">
            The document is listed with this control and in report packs as
            outside evidence. The product does not check it, so the control
            stays “Outside evidence”, not “Evidenced”.
          </p>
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
          <Button
            intent="approve"
            variant="outline"
            onClick={send}
            disabled={busy || !file}
          >
            <Upload aria-hidden="true" />
            {busy ? "Uploading…" : "Upload"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** The documents on file, for the control's sheet: download for every
 *  reader, delete for owners and admins. */
export function OutsideDocsList({
  frameworkId,
  control,
}: {
  frameworkId: string;
  control: ComplianceControl;
}) {
  const { docs, canEdit, reload } = useControlExtras();
  const list = docs.get(controlKey(frameworkId, control.ref)) ?? [];
  const [busy, setBusy] = useState<string>();
  const [deleting, setDeleting] = useState<ControlEvidenceDoc>();

  const remove = async (d: ControlEvidenceDoc) => {
    setBusy(d.id);
    try {
      await complianceExtrasApi.remove(d.id);
      reload();
      toast.success(`${d.filename} deleted`);
    } catch (err) {
      toast.error(
        err instanceof Error ? err.message : "Could not delete the document",
      );
    } finally {
      setBusy(undefined);
    }
  };

  return (
    <div className="flex flex-col gap-2">
      <h4 className="text-[13px] font-semibold text-foreground">
        Outside evidence on file
      </h4>
      {list.length === 0 ? (
        <p className="text-sm text-foreground-secondary">
          Nothing uploaded yet.
          {canEdit ? " Use Upload on the control’s row to add a document." : ""}
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {list.map((d) => (
            <li
              key={d.id}
              className="rounded-lg border border-border bg-background p-3"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div
                    className="truncate text-sm font-medium text-foreground"
                    title={d.filename}
                  >
                    {d.filename}
                  </div>
                  <div className="text-[12.5px] text-foreground-secondary">
                    {formatBytes(d.size_bytes)} ·{" "}
                    {new Date(d.uploaded_at).toLocaleDateString("en-IN", {
                      day: "numeric",
                      month: "short",
                      year: "numeric",
                    })}
                    {d.uploaded_by_email ? ` · ${d.uploaded_by_email}` : ""}
                  </div>
                  {d.note ? (
                    <div className="mt-1 text-[12.5px] text-foreground-secondary">
                      {d.note}
                    </div>
                  ) : null}
                  <div
                    className="mt-1 font-mono text-[11.5px] text-muted-foreground"
                    title={d.sha256}
                  >
                    SHA-256 {d.sha256.slice(0, 12)}…{d.sha256.slice(-4)}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <InfoTooltip text="Downloads the document; the download is recorded in the audit log.">
                    <a
                      href={evidenceDownloadURL(d.id)}
                      className={buttonVariants({
                        variant: "ghost",
                        size: "icon-sm",
                      })}
                      aria-label={`Download ${d.filename}`}
                    >
                      <Download aria-hidden="true" />
                    </a>
                  </InfoTooltip>
                  {canEdit ? (
                    <InfoTooltip text="Deletes the document; refused while a legal hold is in force.">
                      <button
                        type="button"
                        className={buttonVariants({
                          variant: "ghost",
                          size: "icon-sm",
                        })}
                        aria-label={`Delete ${d.filename}`}
                        disabled={busy === d.id}
                        onClick={() => setDeleting(d)}
                      >
                        <Trash2 aria-hidden="true" />
                      </button>
                    </InfoTooltip>
                  ) : null}
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
      <p className="text-[12.5px] text-muted-foreground">
        Report packs list these documents with the control. The product does not
        check them, so the control is not counted as evidenced.
      </p>
      <AlertDialog
        open={deleting !== undefined}
        onOpenChange={(o) => o || setDeleting(undefined)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete “{deleting?.filename}”?</AlertDialogTitle>
            <AlertDialogDescription>
              It is removed from this control and from report packs generated
              from now on. Packs already generated keep listing it. The deletion
              is recorded in the audit log.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (deleting) void remove(deleting);
                setDeleting(undefined);
              }}
            >
              Delete document
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
