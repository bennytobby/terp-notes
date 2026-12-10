# Dec 10 outage: archiver 8 is ES-module-only

## What broke

After #27 and #28 merged on Dec 10, every request to terp-notes.org returned
`FUNCTION_INVOCATION_FAILED`. #27 moved `archiver` to `^8.0.0`, which ships only
as an ES module. `server.js` loaded it at startup with
`const { ZipArchive } = require('archiver')`. Vercel's Node 22 runtime refuses
`require()` of an ES module, so the function crashed before it served anything.
CI stayed green because CI starts the server on a Node that allows that
`require()`.

## Fix

- `server.js` loads archiver with `await import('archiver')` inside the two
  places that build a ZIP (`createZipFromFiles` and `/bulk-download`), so
  startup no longer touches it.
- `playwright.config.js` starts the server with
  `node --no-experimental-require-module`, which turns on the same rule Vercel
  enforces, so the browser tests fail if this comes back.
- `docs/INVARIANTS.md` records the rule as RUNTIME-1.

## Before and after (local, Node 26 with the flag)

| Check | `origin/main` server.js | This branch |
| --- | --- | --- |
| `node --no-experimental-require-module -e "require('archiver')"` | `ERR_REQUIRE_ESM` | n/a (no longer required at startup) |
| `npx playwright test e2e/smoke.spec.js` | web server fails to start: `ERR_REQUIRE_ESM ... archiver/index.js from server.js` | passes |
| Full `npx playwright test` with local MongoDB | n/a | 13 passed, 18 skipped (need S3, run in CI) |
| `npm run test:unit` | n/a | 66 passed |
| `await import('archiver')` builds a ZIP under the flag | n/a | 128-byte archive starting `PK` |

The ZIP download browser test (`e2e/upload.spec.js`) needs S3, so it only runs
in CI.

## Production

A Vercel deployment built from this change passed the smoke checks and was
promoted to terp-notes.org on Dec 10. Checked again before committing:
`/`, `/login`, `/register` and `/health` all return 200.
