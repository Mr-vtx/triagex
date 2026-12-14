# Contributing to Triagex

Thanks for wanting to help. Triagex is a small, read-only Linux diagnostics tool, so a few rules matter more here than in most projects. Please read the next section before you write code.

## The rules

1. **Read-only.** Triagex looks and explains. It never changes the system it runs on.
2. **No outbound network.** No telemetry, no update checks, no CDN assets. Loopback only.
3. **Evidence, not root causes.** Every finding shows what was seen and the next command to run. Never write "the problem is".
4. **Say what could not be checked.** `null` means "not available", not "healthy". Skipped checks are always shown.
5. **Server text is untrusted.** Log lines, process names and container names can contain anything an attacker sent. Never render them as HTML.
6. **Be honest about testing.** A unit test is not an integration test. Say which one your change has.

## Where to help

| Area | Where | What you need |
|---|---|---|
| Dashboard UI | `dashboard/` | Node 20+, TypeScript, React. No Rust, no server. See [dashboard/README.md](dashboard/README.md). |
| Collectors and checks | `crates/core/` | Rust 1.88+ |
| CLI and terminal UI | `crates/cli/` | Rust 1.88+ |
| Docs | `docs/`, `README.md` | Just a keyboard |

Look for issues labelled `good first issue`. Dashboard pieces are listed in the table in [dashboard/README.md](dashboard/README.md), one issue each.

## Before you start

- **Comment on the issue first** so two people don't build the same thing. If there is no issue for your idea, open one and wait for a reply before spending days on it.
- **One piece per PR.** Small PRs get reviewed fast. Big ones sit.
- **Adding a dependency?** Say which one in the issue first. Triagex ships as one static binary, so size and supply chain matter.

## Dashboard changes

```sh
cd dashboard
npm install
npm run dev
```

Before you open a PR, all three must pass:

```sh
npm run typecheck
npm run build
npm run lint
```

Also:

- Get data only through `getInvestigation()` in `src/api.ts`.
- Don't edit `src/types.ts` to suit your UI. It mirrors the Rust structs. If data is missing, open an issue.
- Use the theme colors (`bg-panel`, `text-muted`, `text-accent`). Don't hard-code colors.
- Include a screenshot in the PR.

## Rust changes

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All three must pass. If you touch Docker or Redis diagnostics, also run `./scripts/smoke.sh` (needs Docker).

Please add a test for every new check or bug fix. New findings need the standard shape: `id`, `severity`, `title`, `evidence`, `next_step`, `source`.

## Pull requests

- Say what changed and why, in a few lines.
- Link the issue (`Fixes #12`).
- Note how you tested it: unit test, integration test, or ran it on a real machine.
- Add a line to `CHANGELOG.md` under `Unreleased` if users would notice the change.

## Sharing real output

Output from a real server can contain hostnames, IPs, usernames and paths. Generate it with `triagex --anonymize`, and still read it before you paste it into an issue.

## Security problems

Don't open a public issue. Follow [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contribution is licensed under the same license as the project (see [LICENSE](LICENSE)).