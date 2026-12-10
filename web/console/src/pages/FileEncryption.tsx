import { useState } from "react";
import { api, ApiError, recoverEncryptedFile } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/**
 * The encrypt verdict (internal/filecrypt): files are encrypted with this
 * workspace's key, which every enrolled device holds, so only the
 * workspace's devices open them (`dssone-agent open file.dssenc`). An owner
 * can recover a file here, with a step-up and a reason; every recovery is
 * audited.
 */
export function FileEncryption({
  isOwner,
  onUnauthenticated,
}: {
  isOwner: boolean;
  onUnauthenticated: () => void;
}) {
  const keys = useAsync(() => api.fileKeys(), [], { onUnauthenticated });
  const [file, setFile] = useState<File>();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [note, setNote] = useState<string>();

  const recover = async () => {
    if (!file) return;
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const out = await recoverEncryptedFile(file, reason.trim());
      const url = URL.createObjectURL(out.blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = out.name;
      a.click();
      URL.revokeObjectURL(url);
      setNote(`${out.name} recovered. The recovery is in the audit log.`);
      setReason("");
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "The file was not recovered.",
      );
    } finally {
      setBusy(false);
    }
  };

  const rotate = async () => {
    setError(undefined);
    setNote(undefined);
    try {
      await api.rotateFileKey();
      setNote(
        "A new key is current. Files encrypted under older keys still open.",
      );
      keys.reload();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "The key was not rotated.",
      );
    }
  };

  const list = keys.data?.keys ?? [];
  return (
    <section className="space-y-4">
      <h1 className="text-lg font-semibold">File encryption</h1>
      <p className="text-sm text-muted-foreground">
        A policy with the <b>Encrypt</b> action stops the operation and encrypts
        the file where it is, as <code>name.dssenc</code>. Only this workspace's
        devices can open it: on Linux,{" "}
        <code>dssone-agent open name.dssenc</code>. Uploads, email and printing
        are blocked instead, since there is no file to encrypt.
      </p>
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}

      <div className="space-y-2">
        <h2 className="text-base font-semibold">Keys</h2>
        {list.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No key yet: the first is made when a device asks for one.
          </p>
        ) : (
          <ul className="text-sm">
            {list.map((k) => (
              <li key={k.id}>
                <code className="text-xs">{k.id.slice(0, 8)}</code> made{" "}
                {new Date(k.created_at).toLocaleString()}
                {k.created_by ? ` by ${k.created_by}` : ""}{" "}
                {k.current && <b>(current)</b>}
              </li>
            ))}
          </ul>
        )}
        {isOwner && (
          <Button size="sm" variant="outline" onClick={() => void rotate()}>
            Rotate key
          </Button>
        )}
      </div>

      {isOwner && (
        <div className="space-y-2">
          <h2 className="text-base font-semibold">Recover a file</h2>
          <p className="text-sm text-muted-foreground">
            Opens an encrypted file here, for a person who lost access or for an
            investigation. You will be asked to confirm with your second factor.
          </p>
          <div className="flex flex-wrap items-end gap-2 text-sm">
            <Input
              type="file"
              aria-label="Encrypted file"
              accept=".dssenc"
              className="max-w-xs"
              onChange={(e) => setFile(e.target.files?.[0])}
            />
            <Input
              aria-label="Reason"
              className="min-w-72 flex-1"
              placeholder="Why (kept in the audit log)"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <Button
              size="sm"
              disabled={busy || !file || !reason.trim()}
              onClick={() => void recover()}
            >
              {busy ? "Opening…" : "Recover"}
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}
