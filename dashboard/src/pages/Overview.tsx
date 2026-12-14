import type { Investigation } from "../types";
import { countBySeverity, formatTime, formatUptime, worstSeverity } from "../lib/format";
import { link } from "../lib/route";
import { MeterBar, Panel, SeverityBadge } from "../components/ui";

// null in the data means "not available", never "healthy". Each row here says which one it is.
function sources(d: Investigation): [string, string][] {
  const docker = d.docker ? `${d.docker.containers.length} containers` : "not detected";
  const redis = d.redis ? `${d.redis.addr}, ${d.redis.role}` : "not detected";
  const nginx = d.nginx ? `config ${d.nginx.config.state.replace("_", " ")}, ${d.nginx.processes} processes` : "not detected";
  const procs = d.processes ? `${d.processes.total} processes` : "could not read /proc";
  const units =
    d.failed_units === null
      ? "not queried"
      : d.failed_units.length === 0
        ? "no failed units"
        : `${d.failed_units.length} failed`;
  const integ = d.integrity
    ? `${d.integrity.checked} paths checked against baseline "${d.integrity.name}"`
    : "no comparison (run report --verify)";
  return [
    ["Docker", docker],
    ["Redis", redis],
    ["nginx", nginx],
    ["Processes", procs],
    ["systemd", units],
    ["File integrity", integ],
  ];
}

function Status({ d }: { d: Investigation }) {
  const worst = worstSeverity(d.findings);
  const crit = countBySeverity(d.findings, "critical");
  const warn = countBySeverity(d.findings, "warning");
  const text =
    worst === null
      ? "No findings from the checks that ran"
      : `${crit} critical, ${warn} warning${warn === 1 ? "" : "s"}`;
  return (
    <div className="flex flex-wrap items-center gap-3">
      {worst && <SeverityBadge severity={worst} />}
      <span className="text-lg font-semibold">{text}</span>
      <span className="text-sm text-muted">
        Generated {formatTime(d.generated_at)}
        {d.since ? `, logs from the last ${d.since}` : ""}
      </span>
    </div>
  );
}

export default function Overview({ data: d }: { data: Investigation }) {
  const top = d.findings.slice(0, 3);
  return (
    <div className="space-y-4">
      <Panel title="Status">
        <Status d={d} />
      </Panel>

      <Panel title="Host">
        <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
          {(
            [
              ["Hostname", d.host.hostname],
              ["OS", d.host.os ?? "unknown"],
              ["Kernel", d.host.kernel ?? "unknown"],
              ["Uptime", formatUptime(d.host.uptime_secs)],
              ["CPU cores", String(d.host.cpu_cores)],
            ] as const
          ).map(([k, v]) => (
            <div key={k}>
              <dt className="text-xs text-muted">{k}</dt>
              <dd className="font-medium">{v}</dd>
            </div>
          ))}
        </dl>
      </Panel>

      <Panel title="Gauges">
        {d.meters.length === 0 ? (
          <p className="text-sm text-muted">No gauges available (see Skipped).</p>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            {d.meters.map((m) => (
              <MeterBar key={m.label} meter={m} />
            ))}
          </div>
        )}
      </Panel>

      <Panel title="Worst findings" right={<a className="text-sm text-accent underline" href={link("findings")}>All findings</a>}>
        {top.length === 0 ? (
          <p className="text-sm text-muted">Nothing flagged by the checks that ran.</p>
        ) : (
          <ul className="space-y-2">
            {top.map((f) => (
              <li key={f.id} className="flex items-start gap-3">
                <SeverityBadge severity={f.severity} />
                <a className="text-sm underline" href={link("findings", f.id)}>
                  {f.title}
                </a>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Panel title="What was looked at">
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
          {sources(d).map(([k, v]) => (
            <div key={k} className="flex justify-between gap-3 border-b border-line pb-1">
              <dt className="text-muted">{k}</dt>
              <dd className="text-right">{v}</dd>
            </div>
          ))}
        </dl>
        <details className="mt-3 text-sm">
          <summary className="cursor-pointer text-muted">Readings taken</summary>
          <ul className="mt-2 list-disc space-y-1 pl-5">
            {d.readings.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </details>
      </Panel>

      <Panel title="Skipped">
        {d.skipped.length === 0 ? (
          <p className="text-sm text-muted">Nothing was skipped.</p>
        ) : (
          <>
            <p className="mb-2 text-sm text-muted">These checks could not run. Their results are missing, not clean.</p>
            <ul className="list-disc space-y-1 pl-5 text-sm">
              {d.skipped.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          </>
        )}
      </Panel>
    </div>
  );
}
