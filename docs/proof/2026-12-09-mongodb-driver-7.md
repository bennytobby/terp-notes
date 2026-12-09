# MongoDB driver 7.8+ (GHSA-qmhq-mh7j-xr7c, GHSA-77w5-j825-v4qm)

Advisories: https://github.com/advisories/GHSA-qmhq-mh7j-xr7c (Critical, forged SRV record redirects
`mongodb+srv://` traffic, fixed only in 7.8.0) and https://github.com/advisories/GHSA-77w5-j825-v4qm
(High, reply leak after a `timeoutMS` timeout, fixed in 6.22.0 and 7.8.0).

## Research notes on the source

Before any code changed, a read-only researcher with web access read both advisory pages, the fix
commits and pull requests in mongodb/node-mongodb-native, and the v7.8.0 release notes. The driver
is Apache-2.0 (its `LICENSE.md`); no code was copied from it. What the researcher found:

- **SRV redirect (CVE-2026-126837, CWE-180).** Affects `>=3.3.3 <7.8.0`, with no 6.x fix. For a
  `mongodb+srv://` string the driver looks up `_mongodb._tcp.<host>` and checks each returned target
  shares the parent domain (`checkParentDomainMatch`), but it checked the raw name. A target that
  ends in the right domain but contains a `/` passes, and the address the driver builds stops at the
  `/`, so it connects to the attacker's host. TLS doesn't help, since the certificate is checked
  against that host. It needs control of DNS answers; app input can't trigger it. Fix (commit
  19e2d3b, PR #5065, NODE-7830, in `src/connection_string.ts`, `src/sdam/srv_polling.ts`,
  `src/sdam/topology.ts`, `src/utils.ts`, `src/mongo_client.ts`): each host is normalized first
  (`normalizeDnsName`: lowercase, no trailing dot, IDN to `xn--`) and then checked (`verifySrvHost`)
  at the first lookup and on every SRV poll. Two new options, `srvAllowedHostsSuffix` and
  `srvHostValidator`, can pin the allowed hosts further.
- **Reply leak (CVE-2026-119179, CWE-226).** Affects `>=6.11.0 <6.22.0` and `>=7.0.0 <7.8.0`. With
  `timeoutMS` set, a slow write that ran out of time threw `MongoOperationTimeoutError` and returned
  its connection to the pool with the reply unread, so the next query on it got that reply. Fix
  (commits 389fb72 and 8345fe1, PRs #5085 and #5091, NODE-7929/7958/7974): `timeoutMS` and
  `timeoutMode` become deprecated no-ops (marked ignored and skipped by `parseOptions`). The release
  notes point to `serverSelectionTimeoutMS`, `waitQueueTimeoutMS`, `socketTimeoutMS` and `maxTimeMS`.
- **Workaround named by the advisory** for anyone who can't take 7.8: a plain `mongodb://` string
  with an explicit host list instead of `mongodb+srv://`.
- **Cautions:** 6 to 7 is a major bump (three-argument `createIndex`, unordered bulk-write
  `insertedIds`, GridFS `$eq`, Node 20.19+). Not read: the Jira tickets, NVD entries, the 6.22.0
  backport commit and the `src/utils.ts` diff.

## Adoption decision, checked against those notes

| Option from the notes | Taken? | Why |
| --- | --- | --- |
| Upgrade to `^7.8.0` | Yes | The only release that fixes the Critical bug. The documented setup uses a `mongodb+srv://` string (`CONTRIBUTING.md:34`), so the SRV lookup path is most likely live in production (agents can't read the deployed value). |
| Stay on 6.22.0 | No | It fixes only the reply leak, which the app was already clear of (see Before). |
| Switch to a plain `mongodb://` host list | No | It would mean editing the production database address, which agents can't see, and it isn't needed once 7.8 is in. |
| Set `srvAllowedHostsSuffix` | Not now | 7.8 already normalizes before checking. Pinning a domain no one has confirmed from the production settings could block the database on deploy. Param can add it once the host is confirmed. |
| Keep `timeoutMS`/`timeoutMode` out | Yes | `utils/mongo-client.js` sets neither, and `test/mongo-driver.test.js` checks the client's effective options. |
| Check that the API changes don't hit the app | Yes | See "Driver 7 changes checked" below. |

## Before (`mongodb ^6.20.0`, `connect-mongo ^5.1.0`)

- `npm ls mongodb`: `mongodb@6.22.0`, shared with `connect-mongo@5.1.0`. No Mongoose.
- The timeout leak was already fixed by 6.22.0, and the app never set `timeoutMS`.
- `npm audit --omit=dev`: 12 vulnerabilities (9 moderate, 1 high, 2 critical). The two critical
  ones are `mongodb >=3.3.3 <7.8.0` and `connect-mongo 4.0.0-rc1 - 5.1.0` (through the driver).
- `connect-mongo@5.1.0` declares `mongodb >= 5.1.0 < 7`, so the driver can't move to 7 alone.
- With `mongodb@6.22.0` installed, `node --test test/mongo-driver.test.js` fails the version check
  ("mongodb 6.22.0 is below 7.8.0") and the `timeoutMode` check (6.22 still accepts it). The
  connection-string `timeoutMS` test passes there too, because 6.22.0 also ignores it.

## After (`mongodb ^7.8.0`, `connect-mongo ^6.0.0`)

- `npm ls mongodb`: `mongodb@7.10.0`, deduped under `connect-mongo@6.0.0` (peer `mongodb >=5.0.0`).
- connect-mongo 6 exports the store by name (`exports.MongoStore`, `exports.default`), so
  `server.js` now takes `{ MongoStore }`. Its options (`clientPromise`, `dbName`, `touchAfter`,
  `ttl`) are unchanged.
- The client's options moved, unchanged, from `server.js` to `utils/mongo-client.js`, so the test
  builds the same client the app does. On 7.10.0 the effective `timeoutMS` is unset whether it comes
  from code or from `?timeoutMS=5000` in the connection string, and `?timeoutMode=` is refused.
  As a check that the test catches a regression, adding `timeoutMS: 5000` to the app's options made
  it fail.
- `npm audit --omit=dev`: 10 vulnerabilities (9 moderate, 1 high), none in `mongodb` or
  `connect-mongo`. The rest come from `archiver` and `uuid` and are unrelated to this change.
- `node --check server.js` passes; `npm run test:unit`: 66 passed, 0 failed (Node 26 locally).
- `npx playwright test` against a local MongoDB 8.2: 13 passed, 17 skipped. Each skipped spec needs
  an S3 endpoint, which only CI has (`.github/workflows/ci.yml`, S3Mock). Sign-in, the signed-in
  404 page, MCP, course staff, study-buddy API and every operator-injection test ran and passed.
  One run started right after MongoDB was launched failed the course-staff spec once (that run took
  34 s against about 5 s normally); the spec passed alone and the full suite passed again after.
- Screenshot of the signed-in 404 page after sign-in showed the "Dashboard" header button and
  "Go to your notes", so the session written by connect-mongo 6 was read back on the next request.

## Driver 7 changes checked

The app calls no API the 7.x release notes change: `createIndex` is only called with two arguments
(`server.js`, `utils/course-staff.js`), and there are no unordered bulk writes that read
`insertedIds`, no GridFS and no client-side encryption. Driver 7 needs Node 20.19+; the app pins
Node 22.x.
