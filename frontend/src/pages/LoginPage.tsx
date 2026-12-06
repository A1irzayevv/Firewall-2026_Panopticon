import { useState, type FormEvent } from "react";
import { api } from "../api/client";
import { LogoMark } from "../components/Icons";

const inputCls =
  "mt-1.5 w-full rounded-lg border border-separator bg-bg px-3 py-2.5 text-body text-label outline-none focus:border-tint";
const labelCls = "mt-5 block text-footnote font-semibold text-secondary";

/** Shown instead of the app until the user signs in. */
export function LoginPage({ onLogin }: { onLogin: (user: string) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ready = username.trim() !== "" && password !== "";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await api.login(username.trim(), password);
      setPassword("");
      onLogin((await api.me()).user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <form onSubmit={submit} className="w-full max-w-[400px] rounded-sheet bg-group p-8">
        <div className="flex items-center gap-2.5">
          <LogoMark />
          <span className="text-headline">Panopticon</span>
        </div>
        <h1 className="mt-6 text-title-2">Sign in</h1>

        <label htmlFor="username" className={labelCls}>Username</label>
        <input id="username" autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus
          value={username} onChange={(e) => setUsername(e.target.value)} className={inputCls} />

        <label htmlFor="password" className={labelCls}>Password</label>
        <input id="password" type="password" autoComplete="current-password"
          value={password} onChange={(e) => setPassword(e.target.value)} className={inputCls} />

        {error && <p role="alert" className="mt-4 text-callout text-sev-critical">{error}</p>}
        <button type="submit" disabled={busy || !ready}
          className="mt-6 w-full rounded-full bg-tint px-6 py-2.5 text-headline text-white hover:bg-[#409CFF] disabled:opacity-50">
          {busy ? "Signing in…" : "Sign in"}
        </button>
        <p className="mt-4 text-footnote text-secondary">No account? Ask your administrator to create one.</p>
      </form>
    </main>
  );
}
