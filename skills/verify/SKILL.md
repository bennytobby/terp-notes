---
name: verify
description: Boot Terp Notes with local test services and verify its browser flows before reporting a change complete.
---

# Verify Terp Notes

Use Node 22 and npm. Start a throwaway local MongoDB and S3Mock as shown in
`.github/workflows/ci.yml`. Export the local MongoDB URL, S3Mock endpoint, test
bucket and dummy AWS credentials from that workflow. Leave `BASE_URL` unset.
Use only local test accounts, buckets and databases.

Run these from the worktree:

```sh
npm install --include=dev --no-audit --no-fund
node --check server.js
npm run build
npm run test:unit
npx playwright install chromium
npm run test:e2e
```

Playwright starts the app on port 3311. For storage changes, exercise both
`e2e/upload.spec.js` and `e2e/direct-upload.spec.js`. Check that the managed
upload and signed PUT store the note, that the dashboard or study buddy shows
it, and that the signed-in download route returns the original bytes.

Capture the sign-in, dashboard and changed flow in a local browser or set
Playwright's `use.screenshot` to `on` in a temporary config. Open the images
and check the visible result. Use desktop and 390 px views when a screen
changed. Report which checks and flows ran, what the screenshots showed, and
any verification that was blocked.
