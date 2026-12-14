# triagex dashboard

A local web UI for triagex. It shows what `triagex --json` already prints: system gauges, findings with evidence and next steps, processes, Docker, Redis, nginx, grouped logs, file integrity.

It runs on the server itself, on loopback only, and will ship inside the triagex binary.

**Status:** UI work is open. Vans (maintainer) is building the Rust side that serves the data. You don't need Rust, a server, or any triagex install to build UI. You work against sample data.

## Stack

Please stick to this. It is chosen so the build can be embedded in a single static binary.

- TypeScript (strict)
- React + Vite
- Tailwind CSS
- Node 20 or newer

Hard rules, because of how triagex works:

- **Static output only.** `npm run build` must produce plain files in `dist/`. No Next.js, no SSR, no server code. Use hash routing (`#/findings`), not path routing.
- **No network, ever.** No CDN scripts, Google Fonts, analytics, icon fonts from a URL, or remote images. Everything is bundled. triagex promises no outbound connections, and the dashboard keeps that promise.
- **Small dependencies.** Prefer plain SVG for charts and sparklines. If you want a library, say which one in the issue first.

## Run it

```bash
cd dashboard
npm install
npm run dev
```

Before you open a PR:

```bash
npm run typecheck
npm run build
npm run lint
```

## The data

Everything comes from one function: `getInvestigation()` in `src/api.ts`. For now it returns `fixtures/investigation.json`. When the server exists, it will call `GET /api/investigation` instead, and your components will not need to change. So **only ever fetch data through that function.**

The shape of the data is in `src/types.ts`. It mirrors the Rust structs, so read it before you start. The things that trip people up:

- `null` means "not available". It does not mean healthy and it does not mean zero. `docker: null` means Docker wasn't found, not that there are no containers.
- `skipped` lists checks that could not run, with the reason. Always show it.
- `integrity` is `null` unless the report was run with `--verify`.
- Don't edit `src/types.ts` to suit your UI. If data is missing, open an issue.

The fixture is hand-written to cover most panels. To test empty and error states, copy it and set fields to `null` or `[]`.

## Rules the UI must follow

These come from the tool itself.

1. **Always show evidence and the next step** for every finding. That is the whole point of triagex.
2. **Never claim a root cause.** Say "evidence", not "cause". Wording like "the problem is" is wrong. Show what was seen.
3. **Never hide what could not be checked.** Show `skipped`, and treat `null` as "not checked".
4. **Treat all text from the server as untrusted.** Log samples, process names and container names can contain anything an attacker sent. Render them as plain text. Never use `dangerouslySetInnerHTML`.
5. **Show finding ids** (like `disk.usage:/`). They match the terminal, JSON and Markdown output, so people can paste them into issues.
6. **Read-only.** No buttons that change the server. The dashboard looks and explains. It never fixes.

## Where things live

- `src/routes.tsx` lists the pages. A page is a component in `src/pages/`. Unbuilt pages are `Placeholder`s: replace one with your component.
- `src/components/ui.tsx` has the shared pieces (panel, severity badge, gauge bar). Reuse them so pages look alike.
- `src/lib/` has formatting, hash routing and the theme (purple or green, light or dark). Colors come from CSS variables in `src/index.css`, used as `bg-panel`, `text-muted`, `text-accent` and so on. Don't hard-code colors.

## What to build

A basic version of the app shell, Overview and Findings already exists, so you can see how a page is put together. Everything else below is open. Pick one, comment on its issue so two people don't do the same thing, and open one PR per piece.

| Piece | What it covers |
|---|---|
| App shell (basic done) | Better layout, mobile nav, keyboard shortcuts, polish on the theme |
| Overview (basic done) | Better gauges, a richer status header, links from each "what was looked at" row to its page |
| Findings (basic done) | Search, sort options, deep links, grouping by `source`, better copy button |
| Logs | `log_groups` table with count, program, first and last seen, a 24-bucket sparkline from `timeline`, the sample line |
| Processes | Top CPU, top memory, stuck processes, a notice when `partial_view` is true |
| Containers and services | Docker table (state, health, restarts, OOM), Redis panel, nginx panel, failed systemd units |
| Integrity | The `integrity` diff: added, deleted, modified, permission changes, unreadable paths, digest status |
| States | Loading, error, empty, and "everything is healthy" views |

Also welcome: keyboard navigation, screen reader labels, a layout that works on a phone, and a print stylesheet.

## Out of scope

Logins, accounts, hosted or cloud versions, anything that sends data off the machine, and anything that writes to the server. See `docs/ROADMAP.md`: hosted dashboards are not planned.

## Pull requests

- One piece per PR, with a screenshot.
- `typecheck`, `build` and `lint` must pass.
- Real output from a server can contain hostnames, IPs and paths. If you paste any in an issue, create it with `triagex --anonymize` first, and still read it before you post.

Questions? Open an issue.
