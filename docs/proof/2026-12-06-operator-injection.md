# Operator keys in request input: another student's held file could be taken over

**Found (2026-12-06):** while checking terp-notes against the Mongoose `sanitizeFilter` advisory
(GHSA-25v4-hrwm-qj9f, https://github.com/advisories/GHSA-25v4-hrwm-qj9f). terp-notes doesn't use
Mongoose, but routes put request values straight into MongoDB filters, and a JSON body can make a
value an object such as `{ "$ne": null }`.

## The attack

A signed-in student posts to `/api/confirm-upload` with `fileHash: { "$ne": null }` and class
details that differ from the target file. The "same content, different class" lookup,
`findOne({ fileHash })`, then matches another student's file, and the route reuses it. The
attacker gets a new record they own whose `filename` is the other student's stored S3 key. Held
files (quarantined by the confidential scanner) are visible to their uploader, so the copy is
visible to the attacker.

## Test

`e2e/operator-injection.spec.js`, "a signed-in student can't take over another student's held
file with $ne". It seeds a held file owned by `e2e_opinj_owner` in `OPINJ101`, signs in as
`e2e_opinj`, sends the request for `OPINJ102`, and checks the response and what the attacker owns.
It ran against a throwaway local MongoDB (`mongod` 8.2.6) with no S3. This path doesn't need S3.

## Before (this branch with `app.use(rejectOperatorKeys)` commented out)

```
confirm-upload as e2e_opinj: 200 {"success":true,"duplicate":false,"fileId":"6b1597e06c2fc25853360bdd","held":true,"message":"Uploaded. It looks like it may contain personal information, so an admin will review it before other students can see it.","reusedFromDifferentContext":true}
records owned by e2e_opinj: [{"filename":"1_opinj_owner_held-roster.pdf","quarantined":true}]
    Expected: 400
    Received: 200
  1 failed
```

## After (this branch as committed)

```
confirm-upload as e2e_opinj: 400 {"error":"Field names can't start with $."}
records owned by e2e_opinj: []
  6 passed (1.1s)
```

The full local browser suite with the guard on: 13 passed, 0 failed, 15 skipped. The skipped
tests are the existing upload tests that need S3Mock, which only CI runs. Unit tests: 61 passed.

## Not covered here

The "same class" branch returns the matched record as `existingFile`, but only after deleting the
client-sent `s3Key` from S3, so it can't be shown without S3. The guard refuses the request before
either branch runs. The client-sent `s3Key` itself is a separate hole, filed as a follow-up task.
