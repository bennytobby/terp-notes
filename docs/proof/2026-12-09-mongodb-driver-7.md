# MongoDB driver 7.8+ (GHSA-qmhq-mh7j-xr7c, GHSA-77w5-j825-v4qm)

Advisories: https://github.com/advisories/GHSA-qmhq-mh7j-xr7c (Critical, forged SRV record redirects
`mongodb+srv://` traffic, fixed only in 7.8.0) and https://github.com/advisories/GHSA-77w5-j825-v4qm
(High, reply leak after a `timeoutMS` timeout, fixed in 6.22.0 and 7.8.0).

## Before (`mongodb ^6.20.0`, `connect-mongo ^5.1.0`)

- `npm ls mongodb`: `mongodb@6.22.0`, shared with `connect-mongo@5.1.0`. No Mongoose.
- The timeout leak was already fixed by 6.22.0, and the app never sets `timeoutMS`.
- `npm audit --omit=dev`: 12 vulnerabilities (9 moderate, 1 high, 2 critical). The two critical
  ones are `mongodb >=3.3.3 <7.8.0` and `connect-mongo 4.0.0-rc1 - 5.1.0` (through the driver).
- `connect-mongo@5.1.0` declares `mongodb >= 5.1.0 < 7`, so the driver can't move to 7 alone.
- `node --test test/mongo-driver.test.js` on these versions fails: "mongodb 6.22.0 is below 7.8.0",
  and `require('connect-mongo').MongoStore` is undefined.

## After (`mongodb ^7.8.0`, `connect-mongo ^6.0.0`)

- `npm ls mongodb`: `mongodb@7.10.0`, deduped under `connect-mongo@6.0.0` (peer `mongodb >=5.0.0`).
- connect-mongo 6 exports the store by name (`exports.MongoStore`, `exports.default`), so
  `server.js` now takes `{ MongoStore }`. Its options (`clientPromise`, `dbName`, `touchAfter`,
  `ttl`) are unchanged.
- `npm audit --omit=dev`: 10 vulnerabilities (9 moderate, 1 high), none in `mongodb` or
  `connect-mongo`. The rest come from `archiver` and `uuid` and are unrelated to this change.
- `node --check server.js` passes; `npm run test:unit`: 64 passed, 0 failed (Node 26 locally).
- `npx playwright test` against a local MongoDB 8.2: 13 passed, 17 skipped. Each skipped spec needs
  an S3 endpoint, which only CI has (`.github/workflows/ci.yml`, S3Mock). Sign-in, the signed-in
  404 page, MCP, course staff, study-buddy API and every operator-injection test ran and passed.
- Screenshot of the signed-in 404 page after sign-in showed the "Dashboard" header button and
  "Go to your notes", so the session written by connect-mongo 6 was read back on the next request.

## Driver 7 changes checked

The app calls no API the 7.x release notes change: no `createIndex` with a third argument, no
unordered bulk writes that read `insertedIds`, no GridFS, no client-side encryption, and no
`timeoutMS`/`timeoutMode` (7.8.0 ignores them; `test/mongo-driver.test.js` keeps them out).
Driver 7 needs Node 20.19+; the app pins Node 22.x.
