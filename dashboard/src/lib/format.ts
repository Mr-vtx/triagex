import type { Finding, Severity } from "../types";

export function formatUptime(secs: number | null): string {
  if (secs === null) return "unknown";
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

const rank: Record<Severity, number> = { info: 0, warning: 1, critical: 2 };

export function worstSeverity(findings: Finding[]): Severity | null {
  let worst: Severity | null = null;
  for (const f of findings) {
    if (worst === null || rank[f.severity] > rank[worst]) worst = f.severity;
  }
  return worst;
}

export function countBySeverity(findings: Finding[], s: Severity): number {
  return findings.filter((f) => f.severity === s).length;
}
