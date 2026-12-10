import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { Notice } from "./ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

/**
 * Install the agent on a Linux machine over SSH. Two steps: read the
 * machine's host key and confirm it (compare with `ssh-keyscan` or the
 * machine's console), then push. The password or key is sent once, for this
 * connection, and never stored. The account must be root or have
 * passwordless sudo. Only on servers started with -agent-push.
 */
export function PushAgentCard({ initialHost = "" }: { initialHost?: string }) {
  const [host, setHost] = useState(initialHost);
  const [port, setPort] = useState(22);
  const [fingerprint, setFingerprint] = useState<string>();
  const [confirmed, setConfirmed] = useState(false);
  const [os, setOs] = useState<"linux" | "windows">("linux");
  const [username, setUsername] = useState("root");
  const [useKey, setUseKey] = useState(false);
  const [secret, setSecret] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [result, setResult] = useState<{ exit_code: number; output: string }>();

  const fail = (err: unknown) => {
    if (
      err instanceof ApiError &&
      err.body &&
      typeof err.body === "object" &&
      "exit_code" in err.body
    ) {
      setResult(err.body as { exit_code: number; output: string });
    }
    setError(err instanceof ApiError ? err.message : "That did not work.");
  };

  const probe = async () => {
    setError(undefined);
    setResult(undefined);
    setFingerprint(undefined);
    setConfirmed(false);
    setBusy(true);
    try {
      const out = await api.agentPushProbe(host.trim(), port);
      setFingerprint(`${out.key_type} ${out.host_key_sha256}`);
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const push = async () => {
    if (!fingerprint) return;
    setError(undefined);
    setResult(undefined);
    setBusy(true);
    try {
      const out = await api.agentPush({
        host: host.trim(),
        port,
        username: username.trim(),
        ...(useKey
          ? { private_key: secret, passphrase: passphrase || undefined }
          : { password: secret }),
        host_key_sha256: fingerprint.split(" ").pop() ?? "",
        reason: reason.trim(),
        os,
      });
      setResult(out);
    } catch (err) {
      fail(err);
    } finally {
      setSecret("");
      setPassphrase("");
      setBusy(false);
    }
  };

  return (
    <section className="space-y-2" aria-label="Push the agent">
      <h2 className="text-base font-semibold">Install the agent over SSH</h2>
      <p className="text-sm text-muted-foreground">
        For machines this server can reach: Linux, or Windows through its
        built-in OpenSSH server. The password or key is used for this one
        connection and never stored. On Linux the account must be root or have
        passwordless sudo; on Windows, a member of Administrators.
      </p>
      {error && <Notice>{error}</Notice>}
      <div className="flex flex-wrap items-end gap-2 text-sm">
        <Select
          value={os}
          onValueChange={(v) => {
            const next = v as "linux" | "windows";
            setOs(next);
            setUsername(next === "windows" ? "Administrator" : "root");
          }}
        >
          <SelectTrigger
            aria-label="Operating system"
            className="w-fit min-w-[150px]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="linux">Linux</SelectItem>
            <SelectItem value="windows">Windows (OpenSSH)</SelectItem>
          </SelectContent>
        </Select>
        <input
          aria-label="Host"
          className="rounded border px-2 py-1"
          placeholder="10.0.4.21 or build-07.corp"
          value={host}
          onChange={(e) => {
            setHost(e.target.value);
            setFingerprint(undefined);
            setConfirmed(false);
          }}
        />
        <input
          aria-label="Port"
          type="number"
          className="w-20 rounded border px-2 py-1"
          value={port}
          onChange={(e) => setPort(Number(e.target.value) || 22)}
        />
        <Button
          size="sm"
          variant="outline"
          disabled={busy || !host.trim()}
          onClick={() => void probe()}
        >
          Check host key
        </Button>
      </div>
      {fingerprint && (
        <div className="space-y-2 rounded border p-3 text-sm">
          <div>
            Host key: <code className="text-xs">{fingerprint}</code>
          </div>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
            />
            This is the machine's key (checked with ssh-keyscan or its console)
          </label>
          {confirmed && (
            <div className="grid gap-2 md:grid-cols-2">
              <input
                aria-label="User name"
                className="rounded border px-2 py-1"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={useKey}
                  onChange={(e) => setUseKey(e.target.checked)}
                />
                Use a private key instead of a password
              </label>
              {useKey ? (
                <>
                  <textarea
                    aria-label="Private key"
                    className="rounded border px-2 py-1 font-mono text-xs"
                    rows={4}
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                  />
                  <input
                    aria-label="Key passphrase"
                    type="password"
                    autoComplete="off"
                    className="rounded border px-2 py-1"
                    placeholder="Passphrase (if any)"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                  />
                </>
              ) : (
                <input
                  aria-label="Password"
                  type="password"
                  autoComplete="off"
                  className="rounded border px-2 py-1"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                />
              )}
              <input
                aria-label="Reason"
                className="rounded border px-2 py-1 md:col-span-2"
                placeholder="Why (kept in the audit log)"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
              <div>
                <Button
                  size="sm"
                  disabled={busy || !secret || !reason.trim()}
                  onClick={() => void push()}
                >
                  {busy ? "Installing…" : "Install the agent"}
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
      {result && (
        <div className="space-y-1 text-sm">
          <div className="font-medium">
            {result.exit_code === 0
              ? "Installed. The machine appears under Devices once it checks in."
              : `The install failed (exit ${result.exit_code}).`}
          </div>
          <pre className="max-h-64 overflow-auto rounded border p-2 text-xs">
            {result.output}
          </pre>
        </div>
      )}
    </section>
  );
}
