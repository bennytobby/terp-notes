# MongoDB driver 7.9+ (GHSA-c5cf-gf4q-92vj)

Advisory: https://github.com/advisories/GHSA-c5cf-gf4q-92vj (Moderate, CVE-2026-126835, CWE-923).
Affects `mongodb >=6.7.0 <7.9.0`; fixed in 7.9.0 (commit 9b7f117 in mongodb/node-mongodb-native,
`src/cmap/auth/mongo_credentials.ts`). The driver is Apache-2.0; no code was copied from it.

## The bug

With OIDC sign-in, an app can give the driver a token callback (`OIDC_CALLBACK` or
`OIDC_HUMAN_CALLBACK`) and a list of approved servers (`ALLOWED_HOSTS`). If `ENVIRONMENT` (for example
`azure`) is set as well, the callback's token could go to the connection string's host even when
that host isn't on the list. The fix makes the driver refuse `ENVIRONMENT` together with either
callback. Callbacks can only be passed in code; `ENVIRONMENT` can also come from the connection string.

## Is terp-notes exposed?

No. Checked in this branch:

- `utils/mongo-client.js` passes `serverApi`, pool sizes, `maxIdleTimeMS`,
  `serverSelectionTimeoutMS` and `retryWrites`. No `authMechanism`, no `authMechanismProperties`,
  no callbacks. A new unit test pins that.
- The only connection string is `MONGO_CONNECTION_STRING` from the environment (`server.js:25`);
  no route builds one from user input. The e2e helpers use the same variable.
- No `dropIndexes` calls, so 7.9's stricter `dropIndexes` errors don't apply. Vercel runs Node 22,
  so dropping the forced `autoSelectFamily` changes nothing (no effect on Node 20+, per the 7.9.0
  release notes).

The bump is hygiene: without a lockfile, `^7.8.0` would allow a 7.8.x install.

## Change

- `package.json`: `"mongodb": "^7.9.0"`. `connect-mongo@6` peers on `mongodb >=5.0.0`, so it still fits.
- `test/mongo-driver.test.js`: the version floor is now 7.9.0, plus a test that the app's client
  options carry no OIDC settings.
- `utils/mongo-client.js`: comment saying why there's no OIDC, and what to avoid if it's ever added.

## Proof (2026-12-11, MacBook, Node 22)

- Fresh `npm install` resolved `mongodb` 7.10.0.
- `node --no-experimental-require-module -e "require('mongodb'); require('connect-mongo')"` loads.
- `npm run test:unit`: 67 passed, 0 failed.
- `npx playwright test` with a local `mongod` 8.2.6: 13 passed, 18 skipped (they need S3, which
  only CI has), 0 failed. Screenshots of the signed-in 404 page (header shows Dashboard, so the
  MongoDB session store works) and the 390 px home page looked right.
