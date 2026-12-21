# Agent Guide — ep_headerauth

Etherpad plugin to use a reverse proxy's HTTP headers for authentication.

## Tech stack

* Etherpad plugin framework (hooks declared in `ep.json`)

## Project structure

```
ep_headerauth/
├── AGENTS.md
├── CONTRIBUTING.md
├── ep.json
├── index.js
├── package.json
├── static/
│   ├── tests/
```

## Helpers used

* `ep_plugin_helpers/logger` (`createLogger`) — declared in `package.json`
  dependencies and used for all plugin logging.


## Helpers NOT used

_Only `logger` is used so far; the rest is yet to be audited._


## Running tests locally

`ep_headerauth` runs inside Etherpad's test harness. From an etherpad checkout that has installed this plugin via `pnpm run plugins i --path ../ep_headerauth`:

```bash
# Backend (Mocha) — harness boots its own server
pnpm --filter ep_etherpad-lite run test

# Playwright — needs `pnpm run dev` in a second terminal
pnpm --filter ep_etherpad-lite run test-ui
```

## Standing rules for agent edits

* PRs target `main`. Linear commits, no merge commits.
* Every bug fix includes a regression test in the same commit.
* All user-facing strings in `locales/`. No hardcoded English in templates.
* No hardcoded `aria-label` on icon-only controls — etherpad's html10n auto-populates `aria-label` from the localized string when (a) the element has a `data-l10n-id` and (b) no author-supplied `aria-label` is present. Adding a hardcoded English `aria-label` blocks that and leaves it untranslated. (See `etherpad-lite/src/static/js/vendors/html10n.ts:665-678`.)
* No nested interactive elements (no `<button>` inside `<a>`).
* LLM/Agent contributions are explicitly welcomed by maintainers.

## Quick reference: hooks declared in `ep.json`

* Server: `authenticate`, `getAuthorId`, `handleMessage`, `loadSettings`,
  `preAuthorize`, `socketio`

When adding a hook, register it in both `ep.json` *and* the matching `exports.<hook> = ...` in the JS file.
