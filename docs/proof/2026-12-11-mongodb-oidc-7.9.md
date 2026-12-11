# MongoDB OIDC token advisory (GHSA-c5cf-gf4q-92vj): checked, no change needed

Advisory: https://github.com/advisories/GHSA-c5cf-gf4q-92vj (Moderate, CVE-2026-126835, CWE-923).
Affects `mongodb >=6.7.0 <7.9.0`; fixed in 7.9.0 (commit 9b7f117 in mongodb/node-mongodb-native,
`src/cmap/auth/mongo_credentials.ts`). The driver is Apache-2.0; no code was copied from it.

## The bug

With OIDC sign-in, an app can give the driver a token callback (`OIDC_CALLBACK` or
`OIDC_HUMAN_CALLBACK`) and a list of approved servers (`ALLOWED_HOSTS`). If `ENVIRONMENT` (for example
`azure`) is set as well, the callback's token could go to the connection string's host even when
that host isn't on the list. 7.9.0 refuses `ENVIRONMENT` together with either callback.

## Result: the repo already resolves to a patched driver, so nothing changes

The task said to bump only if `mongodb` resolves to `>=6.7.0 <7.9.0`. It doesn't:

- `package.json` on `main` asks for `"mongodb": "^7.8.0"`. `npm view 'mongodb@^7.8.0' version`
  returns `7.10.0` (2026-12-11).
- A fresh production install of `main`'s `package.json` in an empty folder
  (`npm install --omit=dev --ignore-scripts`) installed `mongodb` 7.10.0.
- A cached `node_modules` (Vercel's build cache) can't hold 7.8.x either. Publish dates from
  `npm view mongodb time`: 7.9.0 on 2026-11-12 and 7.10.0 on 2026-12-03. The repo only moved to
  `^7.8.0` on 2026-12-09 (commit 5b10d7b), so every install under that range picked 7.10.0 or newer.
  Anything cached before then was 6.x, which `^7.8.0` doesn't accept, so npm replaced it.

The app couldn't trigger the bug anyway. `utils/mongo-client.js` sets no `authMechanism`,
`authMechanismProperties` or callbacks, and the connection string comes only from
`MONGO_CONNECTION_STRING` (`server.js:25`), never from user input.

## If this comes up again

If a lockfile is ever added, or the deployed driver is found below 7.9.0, raise the range to
`^7.9.0` and the floor in `test/mongo-driver.test.js` to match. If OIDC is ever added, don't set
`ENVIRONMENT` together with a token callback.
