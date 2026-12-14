import { useEffect, useState } from "react";
import { getInvestigation } from "./api";
import { link, useRoute } from "./lib/route";
import { useTheme } from "./lib/theme";
import { routes } from "./routes";
import type { Investigation } from "./types";

export default function App() {
  const route = useRoute();
  const theme = useTheme();
  const [data, setData] = useState<Investigation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    getInvestigation()
      .then((d) => {
        if (cancelled) return;
        setData(d);
        setError(null);
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [tick]);

  const load = () => {
    setLoading(true);
    setTick((t) => t + 1);
  };

  const current = routes.find((r) => r.path === route.page) ?? routes[0];
  const btn =
    "rounded border border-line px-2 py-1 text-xs hover:border-accent";

  return (
    <div className="mx-auto max-w-5xl px-4 pb-10">
      <header className="flex flex-wrap items-center gap-3 py-4">
        <h1 className="text-xl font-bold text-accent">triagex</h1>
        {data && (
          <span className="text-sm text-muted">{data.host.hostname}</span>
        )}
        <div className="ml-auto flex gap-2">
          <button className={btn} onClick={load} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </button>
          <button className={btn} onClick={theme.toggleMode}>
            {theme.mode === "dark" ? "Light" : "Dark"}
          </button>
          <button className={btn} onClick={theme.toggleAccent}>
            {theme.accent === "purple" ? "Green" : "Purple"}
          </button>
        </div>
      </header>

      <nav
        aria-label="Pages"
        className="mb-4 flex flex-wrap gap-1 border-b border-line"
      >
        {routes.map((r) => (
          <a
            key={r.path}
            href={link(r.path)}
            aria-current={r.path === current.path ? "page" : undefined}
            className={`px-3 py-2 text-sm ${
              r.path === current.path
                ? "border-b-2 border-accent font-semibold text-accent"
                : "text-muted"
            }`}
          >
            {r.label}
          </a>
        ))}
      </nav>

      <main>
        {error && (
          <p
            role="alert"
            className="mb-4 rounded border border-crit p-3 text-sm text-crit"
          >
            Could not load data: {error}
          </p>
        )}
        {data
          ? current.render(data, route.param)
          : !error && <p className="text-sm text-muted">Loading…</p>}
      </main>
    </div>
  );
}
