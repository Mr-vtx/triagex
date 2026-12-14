import type { ReactNode } from "react";
import type { Investigation } from "./types";
import { Placeholder } from "./components/ui";
import Findings from "./pages/Findings";
import Overview from "./pages/Overview";

// To build a page: make src/pages/<Name>.tsx, then swap its Placeholder below for the real component.
export interface RouteDef {
  path: string;
  label: string;
  render: (data: Investigation, param: string | null) => ReactNode;
}

export const routes: RouteDef[] = [
  { path: "overview", label: "Overview", render: (d) => <Overview data={d} /> },
  { path: "findings", label: "Findings", render: (d, p) => <Findings data={d} selectedId={p} /> },
  { path: "logs", label: "Logs", render: () => <Placeholder name="Logs" /> },
  { path: "processes", label: "Processes", render: () => <Placeholder name="Processes" /> },
  { path: "services", label: "Containers and services", render: () => <Placeholder name="Containers and services" /> },
  { path: "integrity", label: "Integrity", render: () => <Placeholder name="Integrity" /> },
];
