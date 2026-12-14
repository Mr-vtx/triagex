import type { Investigation } from "./types";
import sample from "../fixtures/investigation.json";

/**
 * The one place the dashboard gets its data.
 *
 * Right now it returns the sample fixture. Once the triagex server exists it will call
 * GET /api/investigation instead. Build your UI against this function and nothing else,
 * so the switch needs no changes in your components.
 */
export async function getInvestigation(): Promise<Investigation> {
  if (import.meta.env.VITE_USE_MOCK === "false") {
    const res = await fetch("/api/investigation");
    if (!res.ok) throw new Error(`triagex answered ${res.status}`);
    return (await res.json()) as Investigation;
  }
  return sample as Investigation;
}
