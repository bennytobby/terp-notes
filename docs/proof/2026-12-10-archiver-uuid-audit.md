# Archiver and UUID audit proof

## Fresh production installs

On Node 22.24.0 and npm 11.20.0, installed the base and patched manifests in
separate empty directories with `npm install --omit=dev --ignore-scripts`.
Ran `npm ls --omit=dev archiver archiver-utils zip-stream glob minimatch uuid`
and `npm audit --omit=dev` against each install. npm generated a temporary
lockfile in each directory for the audit.

| Installed path | Before | After |
| --- | --- | --- |
| `archiver → archiver-utils → glob → minimatch` | 7.0.1 → 5.0.2 → 10.5.0 → 9.0.9 | Archiver 8.0.0 drops this path |
| `archiver → zip-stream` | 7.0.1 → 6.0.1 → archiver-utils 5.0.2 | 8.0.0 → 7.0.5 |
| `archiver → readdir-glob → minimatch` | 7.0.1 → 1.1.3 → 5.1.9 | 8.0.0 → 3.0.0 → 11.0.12 |
| `googleapis → google-auth-library → gaxios → uuid` | 144.0.0 → 9.15.1 → 6.7.1 → 9.0.1 | Same parents → 11.1.1 |
| `googleapis → googleapis-common → uuid` | 144.0.0 → 7.2.0 → 9.0.1 | Same parents → 11.1.1 |

The audit went from **10 findings (9 moderate, 1 high)** to **1 finding
(1 high)**. All Archiver, glob, minimatch, and UUID findings cleared.
The remaining finding is [the separate Zod advisory](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5).

## Reachability and version choices

- Both the dashboard bulk-download route and the email ZIP helper use Archiver
  in production. They append buffers from S3 with entry names taken from note
  metadata. Neither calls `archive.glob()` or passes user input as a glob
  pattern or option. The installed packages matched the affected ranges for
  [Glob cancellation](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4),
  [Glob ignore handling](https://github.com/advisories/GHSA-c6wh-w8c3-cv3g),
  [minimatch pattern expansion](https://github.com/advisories/GHSA-g3hv-75wg-m249),
  and [minimatch escaping](https://github.com/advisories/GHSA-c859-jr93-m5j4).
- [Archiver 8.0.0](https://github.com/archiverjs/node-archiver/releases/tag/8.0.0)
  is the first release that drops the affected Glob path. It ships as ESM
  and exports the named `ZipArchive` constructor in place of the callable
  factory. The app's Node 22 runtime loads the synchronous module from
  CommonJS. Both ZIP call sites and the scanner test fixture now use the
  constructor.
- Archiver 8.0.0 alone still installed minimatch 10.2.6 through
  `readdir-glob`. The scoped override sets the floor to 11.0.8, the first
  release outside both reported affected ranges. A local `ZipArchive.glob()`
  smoke check also returned the expected `package.json` entry with the override.
- Both installed UUID callers use `v4()` for multipart boundaries. The
  [UUID advisory](https://github.com/advisories/GHSA-w5hq-g745-h8pq) affects
  `v3()`, `v5()`, and `v6()` with a supplied output buffer. The scoped
  override sets the floor to the fixed
  [11.1.1 release](https://github.com/uuidjs/uuid/releases/tag/v11.1.1)
  for both paths under `googleapis`.

## App verification

- `node --check server.js` and `npm run build` passed. `npm run test:unit`
  passed **66 of 66**, including the scanner fixture.
- `npm run test:e2e` passed **31 of 31** with Chromium, throwaway MongoDB 8.2,
  and S3rver as the local S3 stand-in. The suite covered sign-in, dashboard
  search, managed uploads, direct uploads, and downloads.
- The new dashboard test selected two notes, downloaded
  `terp-notes-2-files.zip`, and checked that it contained exactly
  `bulk week 1.txt` and `bulk week 2.txt` with their original bytes.
  The browser screenshots showed the login form, the signed-in Notes dashboard,
  and both notes checked with the Download .zip button enabled.
