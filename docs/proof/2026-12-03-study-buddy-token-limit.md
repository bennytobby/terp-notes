# Study buddy: CMSC216 cheat sheet and practice exam failed

**Report (2026-12-03):** for CMSC216, "Make a cheat sheet" and "Write a practice exam" both
returned "The study buddy is having trouble right now. Try again in a minute." "Quiz me" worked.

## Cause

Groq lists `qwen/qwen3.8-27b` at 8K tokens per minute (https://console.groq.com/docs/rate-limits).
It turns down any single request larger than that, and it counts the reply ceiling in the request.
Before this change, each mode asked for:

| Mode | Note passages | Reply ceiling | Rough request with code-heavy notes (~3 chars/token) |
| --- | --- | --- | --- |
| Quiz | 8 | 1,400 | ~4,900 tokens: fits |
| Cheat sheet | 12 | 1,800 | ~6,900 tokens: at the edge, over a lower free-plan limit or a busy minute |
| Practice exam | 12 | 4,096 | ~9,200 tokens: always over 8K |

That matches the report: quiz works, exam fails, cheat sheet fails.

## What is and isn't proven

- **Proven locally:** `e2e/mock-llm.js` now turns down requests over 8,000 tokens with a
  Groq-style 413. `e2e/study-buddy-long-notes.spec.js` seeds 20 long CMSC216-style notes and
  drives cheat sheet → practice exam → quiz in the browser.
- **Not proven in production:** the Vercel CLI can't read logs for this personal-account project,
  and the agent had no signed-in dashboard, so Groq's actual reason for the production failures
  wasn't seen. Production logs used to record only `AI request failed (<status>)`. They now record
  Groq's own message along with the mode and course, so the next failure shows its cause.

## Before (origin/main 1670aee code, same test)

```
[WebServer] Study buddy error: AI request failed (413)
  ✘  1 e2e/study-buddy-long-notes.spec.js:26:1 › a course with long notes gets a cheat sheet, practice exam and quiz (5.4s)
    Error: expect(locator).toContainText(expected) failed
    Expected substring: "mock exam from lecture-"
    Received string:    "The study buddy is having trouble right now. Try again in a minute."
  1 failed
```

## After (this branch)

```
  ✓  1 e2e/sign-in.spec.js:29:1 › a verified student signs in, sees the dashboard, and gets a real 404 (332ms)
  ✓  2 e2e/smoke.spec.js:4:1 › home, sign-in, sign-up and health check work @live (111ms)
  ✓  3 e2e/smoke.spec.js:26:1 › home page works at phone width (390 px) @live (66ms)
  ✓  4 e2e/study-api.spec.js:5:1 › a signed-in student can generate a cited quiz without typing a question (110ms)
  ✓  5 e2e/study-buddy-long-notes.spec.js:26:1 › a course with long notes gets a cheat sheet, practice exam and quiz (476ms)
  5 passed (1.9s)
```

## Test isolation (CI follow-up)

The first CI run failed this browser test for an unrelated reason. `e2e/mcp.spec.js` also seeds
a CMSC216 note (`pointers.txt`). It became source [1], and the mock repeats that title back, so
the lecture-title check could never match. The test now seeds its own course, `LNOTE216`. With
`mcp.spec.js` run first: the old version fails (`Expected substring: "mock cheat sheet from
lecture-"`) and the new one passes. In the full local suite, 7 tests pass and 15 skip because
they need S3, which only CI has.

Unit tests: `npm run test:unit` reports 54 passed and 0 failed. The test "a request the host calls too
large is retried once with fewer notes" fails against the first version of the retry, which
gave up when its own estimate said everything fit. It passes with the current retry, which always
sends fewer notes after a too-large refusal.
