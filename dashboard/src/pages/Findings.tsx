import { useState } from "react";
import type { Finding, Investigation, Severity } from "../types";
import { SeverityBadge, Panel } from "../components/ui";

type SevFilter = "all" | Severity;

function CopyButton({ text }: { text: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed");
    }
    setTimeout(() => setState("idle"), 1500);
  };
  return (
    <button onClick={copy} className="rounded border border-line px-2 py-0.5 text-xs hover:border-accent">
      {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : "Copy"}
    </button>
  );
}

function FindingRow({ f, open, onToggle }: { f: Finding; open: boolean; onToggle: () => void }) {
  return (
    <li className="rounded-lg border border-line bg-panel">
      <button
        onClick={onToggle}
        aria-expanded={open}
        className="flex w-full items-start gap-3 p-3 text-left"
      >
        <SeverityBadge severity={f.severity} />
        <span className="flex-1 text-sm font-medium">{f.title}</span>
        <code className="hidden text-xs text-muted sm:inline">{f.id}</code>
      </button>
      {open && (
        <div className="space-y-3 border-t border-line p-3 text-sm">
          <div>
            <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">Evidence</h3>
            <p>{f.evidence}</p>
          </div>
          <div>
            <div className="mb-1 flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">Next step</h3>
              <CopyButton text={f.next_step} />
            </div>
            <p className="whitespace-pre-wrap break-words">{f.next_step}</p>
          </div>
          <p className="text-xs text-muted">
            id <code>{f.id}</code> · source {f.source}
          </p>
        </div>
      )}
    </li>
  );
}

export default function Findings({ data, selectedId }: { data: Investigation; selectedId: string | null }) {
  const [sev, setSev] = useState<SevFilter>("all");
  const [source, setSource] = useState("all");
  const [open, setOpen] = useState<Set<string>>(() => new Set(selectedId ? [selectedId] : []));

  // Open the finding named in the URL when it changes (adjusting state during render, not in an effect).
  const [seen, setSeen] = useState(selectedId);
  if (selectedId !== seen) {
    setSeen(selectedId);
    if (selectedId) setOpen((prev) => new Set(prev).add(selectedId));
  }

  const sources = [...new Set(data.findings.map((f) => f.source))].sort();
  const shown = data.findings.filter(
    (f) => (sev === "all" || f.severity === sev) && (source === "all" || f.source === source),
  );

  const toggle = (id: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {(["all", "critical", "warning", "info"] as const).map((s) => (
          <button
            key={s}
            onClick={() => setSev(s)}
            aria-pressed={sev === s}
            className={`rounded-full border px-3 py-1 text-xs capitalize ${
              sev === s ? "border-accent bg-accent/15 text-accent" : "border-line text-muted"
            }`}
          >
            {s}
          </button>
        ))}
        <select
          aria-label="Filter by source"
          value={source}
          onChange={(e) => setSource(e.target.value)}
          className="ml-auto rounded border border-line bg-panel px-2 py-1 text-xs"
        >
          <option value="all">All sources</option>
          {sources.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>

      {data.findings.length === 0 ? (
        <Panel title="Findings">
          <p className="text-sm text-muted">
            Nothing flagged by the checks that ran. Checks that could not run are listed under Skipped on the
            Overview page.
          </p>
        </Panel>
      ) : shown.length === 0 ? (
        <p className="text-sm text-muted">No findings match these filters.</p>
      ) : (
        <ul className="space-y-2">
          {shown.map((f) => (
            <FindingRow key={f.id} f={f} open={open.has(f.id)} onToggle={() => toggle(f.id)} />
          ))}
        </ul>
      )}
    </div>
  );
}
