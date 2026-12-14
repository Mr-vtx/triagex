import type { ReactNode } from "react";
import type { Meter, Severity } from "../types";

const sevClass: Record<Severity, string> = {
  critical: "bg-crit/15 text-crit",
  warning: "bg-warn/15 text-warn",
  info: "bg-info/15 text-info",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${sevClass[severity]}`}>
      {severity}
    </span>
  );
}

export function Panel({ title, right, children }: { title: string; right?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-lg border border-line bg-panel p-4">
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-muted">{title}</h2>
        {right}
      </div>
      {children}
    </section>
  );
}

const barColor: Record<Severity, string> = { critical: "bg-crit", warning: "bg-warn", info: "bg-info" };

export function MeterBar({ meter }: { meter: Meter }) {
  const pct = Math.min(100, Math.max(0, meter.percent));
  return (
    <div>
      <div className="mb-1 flex items-baseline justify-between text-sm">
        <span className="font-medium">{meter.label}</span>
        <span className="tabular-nums">{meter.value}</span>
      </div>
      <div
        role="meter"
        aria-label={meter.label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct}
        className="h-2 overflow-hidden rounded-full bg-line"
      >
        <div className={`h-full ${meter.severity ? barColor[meter.severity] : "bg-accent"}`} style={{ width: `${pct}%` }} />
      </div>
      <p className="mt-1 text-xs text-muted">{meter.detail}</p>
    </div>
  );
}

export function Placeholder({ name }: { name: string }) {
  return (
    <Panel title={name}>
      <p className="text-sm text-muted">
        Not built yet. Open an issue to claim this page, then replace this placeholder. The data for it is in
        src/types.ts and fixtures/investigation.json.
      </p>
    </Panel>
  );
}
