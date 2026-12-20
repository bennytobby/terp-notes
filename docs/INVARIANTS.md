# Invariants

- RUNTIME-1 | The CommonJS server starts and serves core routes with synchronous loading of ES modules disabled, as on Vercel Node 22 | scope: server startup and runtime dependencies | check: npm run test:e2e (Playwright starts Node with --no-experimental-require-module) | from: Dec 10 production outage after #27 | owner: param
