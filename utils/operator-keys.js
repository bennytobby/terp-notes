// Keeps MongoDB query operators out of request input.
//
// Routes put request values straight into native-driver filters, for example
// `findOne({ fileHash: req.body.fileHash })`. A JSON body, an extended query string
// (`?a[$ne]=x`) or a multipart field (`a[$ne]`) can turn that value into an object such as
// `{ "$ne": null }`, which matches every document that has that field set. No real form or API client sends a field
// name that starts with `$`, so any request carrying one is refused before a route runs.
//
// Mongoose's `sanitizeFilter` learned the hard way that a list of banned operators is never
// complete: undocumented internal ones like `$_internalSchemaXor` slipped through. So this
// rejects every `$` key at every depth, with no exceptions. `$` inside values is fine.
// Idea from Mongoose's sanitizeFilter fix (MIT, Automattic), GHSA-25v4-hrwm-qj9f, written fresh
// for terp-notes on 2026-12-06.

const MAX_DEPTH = 32;
const TOO_DEEP = '(nested too deep)';

/** Returns the first key that starts with `$` anywhere in `value`, or null. */
function findOperatorKey(value, depth = 0) {
    if (value === null || typeof value !== 'object' || Buffer.isBuffer(value)) return null;
    // Nothing legitimate nests this deep; refuse rather than leave part of it unchecked.
    if (depth >= MAX_DEPTH) return TOO_DEEP;
    for (const key of Object.keys(value)) {
        if (key.startsWith('$')) return key;
        const nested = findOperatorKey(value[key], depth + 1);
        if (nested) return nested;
    }
    return null;
}

/** Express middleware: 400 for any request whose body or query carries a `$` key. */
function rejectOperatorKeys(req, res, next) {
    const key = findOperatorKey(req.body) || findOperatorKey(req.query);
    if (!key) return next();
    // Log the route and the key only, never the values.
    console.warn('request_rejected_operator_key', { method: req.method, path: req.path, key: String(key).slice(0, 40) });
    return res.status(400).json({ error: "Field names can't start with $." });
}

module.exports = { findOperatorKey, rejectOperatorKeys };
