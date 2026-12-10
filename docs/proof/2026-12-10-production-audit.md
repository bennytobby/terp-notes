# Production audit with both dependency fixes

The Zod patch (PR #28) and PR #27 addressed separate branches of the
dependency tree. Current main (`76d38a3`) combines them, and its fresh
production install reports zero findings.

## Before and after

Re-run on 2026-12-10 with Node 26.13.1 and npm 11.20.0: copy each manifest into its own empty
directory and run these commands. The temporary lockfiles record the fresh
resolutions.

```sh
npm install --omit=dev --ignore-scripts --no-audit --no-fund
npm ls --omit=dev archiver archiver-utils zip-stream glob minimatch uuid zod
npm audit --omit=dev --json
```

| Production path | Zod branch before PR #27 (`dc25d47`) | PR #27 base (`a38095c`) | Combined (main `76d38a3`) |
| --- | --- | --- | --- |
| Archiver → archiver-utils → glob → minimatch | 7.0.1 → 5.0.2 → 10.5.0 → 9.0.9 | Path removed by Archiver 8.0.0 | Path absent |
| Archiver → readdir-glob → minimatch | 7.0.1 → 1.1.3 → 5.1.9 | 8.0.0 → 3.0.0 → 11.0.12 | Same |
| EJS → Jake → filelist → minimatch | 3.1.10 → 10.9.4 → 1.0.6 → 5.1.9 | Same | Same |
| googleapis → google-auth-library → gaxios → uuid | 144.0.0 → 9.15.1 → 6.7.1 → 9.0.1 | Same parents, uuid 11.1.1 | Same |
| googleapis → googleapis-common → uuid | 144.0.0 → 7.2.0 → 9.0.1 | Same parents, uuid 11.1.1 | Same |
| Zod (app, MCP SDK, schema converter peer) | 4.6.6 | 3.25.76 | 4.6.6 |
| npm audit totals | 9 moderate | 1 high (Zod) | 0 |
| `metadata.vulnerabilities` | `{"moderate":9,"high":0,"total":9}` | `{"moderate":0,"high":1,"total":1}` | `{"moderate":0,"high":0,"total":0}` |

npm counts every affected package, not only the ones with their own
advisory. In the `dc25d47` column, three packages carry advisories (glob,
minimatch and uuid) and npm adds six parents that depend on them:
Archiver, archiver-utils, zip-stream, gaxios, googleapis-common, and
googleapis. Zip-stream 6.0.1 shares archiver-utils 5.0.2 in the old tree.
The combined manifest retains the [Archiver and UUID fixes from PR #27](2026-12-10-archiver-uuid-audit.md)
and the exact Zod 4.6.6 pin. Registry verification on the combined install
passed for 327 signatures and 55 attestations.

## Runtime reachability

- **glob** came from Archiver 7's archiver-utils file expansion helper.
  The affected paths concern cancellation and absolute ignore rules during
  filesystem traversal. The dashboard bulk download and email attachment
  code in `server.js` append S3 content with metadata-derived ZIP entry names.
  Those names go through `append()`, and the app supplies no filesystem
  patterns, ignore rules, or cancellation options to Archiver. Archiver 8
  removes the old glob dependency. [Cancellation advisory](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)
  · [Ignore-rule advisory](https://github.com/advisories/GHSA-c6wh-w8c3-cv3g)
- **minimatch** 9.0.9 came from glob 10.5.0. The two affected operations are
  pattern expansion and escaping. The ZIP paths above supply no matching
  patterns and call no escape helper. Archiver 8 still uses readdir-glob for
  its glob API, and the existing scoped override resolves that copy to
  11.0.12, above both affected ranges. EJS's Jake tooling still resolves
  5.1.9 through filelist, which falls outside both ranges.
  [Pattern advisory](https://github.com/advisories/GHSA-g3hv-75wg-m249)
  · [Escaping advisory](https://github.com/advisories/GHSA-c859-jr93-m5j4)
- **uuid** came from two production Google client dependencies. Terp Notes
  lists, imports, and exports documents through `integrations/google-docs.js`.
  The installed gaxios and googleapis-common sources call `uuid.v4()` to
  generate multipart boundaries. The advisory applies to `v3()`, `v5()`,
  and `v6()` with a caller-provided buffer. The existing override under
  googleapis resolves both parents to 11.1.1.
  [UUID advisory](https://github.com/advisories/GHSA-w5hq-g745-h8pq)

The source trace found no app path that reaches the affected operations.
PR #27 already clears the moderate findings and PR #28 clears the Zod
finding, so this record changes no code or manifest.

## App verification

- `node --check server.js` and `npm run build` exited successfully.
  `npm run test:unit` passed 66 of 66, including the MCP schema contract
  and rejection of fractional passage limits.
- `npm run test:e2e` passed all 31 tests in Chromium with throwaway MongoDB
  8.2 and S3rver. The suite covered sign-in, search, managed and direct uploads,
  and a bulk ZIP download that preserved both filenames and the original bytes.
  The MCP flow listed and called tools through both token forms, kept held notes
  out of results, and checked that revocation cut access.
- Reviewed desktop screenshots of the login form, dashboard search narrowed
  to one result, the two-file ZIP download confirmation, and the AI apps
  settings with the token form and connection instructions.
- Google OAuth, live document operations, and email delivery were outside the
  local test setup. The Google dependency assessment used the installed source.
