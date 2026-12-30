"use client";
import { useState } from "react";
import { session } from "@/lib/control-api";
import { Field } from "./action-dialog";
import { Button } from "./ui";

export function SignIn({ onDone }: { onDone: () => Promise<void> }) {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      await session.signIn(token.trim());
      setToken("");
      await onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="max-w-[440px] rounded-[18px] border border-line bg-white p-6 md:p-8" data-testid="sign-in" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
      <h2 className="text-[22px] font-semibold tracking-tight">Sign in</h2>
      <p className="mb-5 mt-1 text-muted">Use your control token. Its role decides what you can change.</p>
      <Field label="Control token" type="password" value={token} onChange={setToken} testId="sign-in-token" />
      {error ? <p role="alert" className="mt-3 text-[14px] text-alert" data-testid="sign-in-error">{error}</p> : null}
      <Button type="submit" variant="primary" className="mt-5" disabled={busy || token.trim() === ""} testId="sign-in-submit">{busy ? "Checking" : "Sign in"}</Button>
    </form>
  );
}
