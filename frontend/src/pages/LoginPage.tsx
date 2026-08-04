import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { KeyRound, ShieldCheck } from "lucide-react";

import { api } from "../lib/api";
import { Button, Card } from "../components/ui";

export function LoginPage() {
  const navigate = useNavigate();
  const [token, setToken] = useState("");
  const [error, setError] = useState<string>();
  const [loading, setLoading] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError(undefined);
    try {
      await api.login(token);
      navigate("/dashboard", { replace: true });
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="grid min-h-screen place-items-center px-4">
      <div className="pointer-events-none fixed inset-0 grid-fade opacity-50" />
      <Card className="relative w-full max-w-md p-7">
        <div className="mx-auto grid size-12 place-items-center rounded-xl border border-violet-400/25 bg-violet-500/10">
          <ShieldCheck className="size-6 text-violet-300" />
        </div>
        <div className="mt-5 text-center">
          <p className="mono text-[10px] font-semibold uppercase tracking-[0.24em] text-violet-400">Sentinel Forge</p>
          <h1 className="mt-2 text-xl font-semibold text-white">Enter the protected enclave</h1>
          <p className="mt-2 text-sm leading-6 text-slate-500">Use the temporary access token issued by your SOC administrator. It is exchanged for an HttpOnly session and is not stored in the browser.</p>
        </div>
        <form className="mt-6 space-y-4" onSubmit={submit}>
          <label className="block">
            <span className="mb-2 block text-xs font-semibold text-slate-400">Access token</span>
            <span className="relative block">
              <KeyRound className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-600" />
              <input
                type="password"
                autoComplete="off"
                value={token}
                onChange={(event) => setToken(event.target.value)}
                className="mono min-h-11 w-full rounded-lg border border-slate-700 bg-slate-950 pl-10 pr-3 text-sm text-slate-200"
                required
                minLength={16}
              />
            </span>
          </label>
          {error && <p className="rounded-md border border-rose-500/20 bg-rose-500/10 p-3 text-xs text-rose-200" role="alert">{error}</p>}
          <Button className="w-full" loading={loading}>Authenticate</Button>
        </form>
      </Card>
    </main>
  );
}
