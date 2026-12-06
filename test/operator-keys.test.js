// Request input must never carry MongoDB operator keys (GHSA-25v4-hrwm-qj9f showed why a list
// of banned operators isn't enough).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { findOperatorKey, rejectOperatorKeys } = require('../utils/operator-keys');

test('finds operators at the top level and inside fields', () => {
    assert.equal(findOperatorKey({ $where: 'sleep(1000)' }), '$where');
    assert.equal(findOperatorKey({ fileHash: { $ne: null } }), '$ne');
    assert.equal(findOperatorKey({ userid: 'a', password: { $regex: '^a' } }), '$regex');
});

test('finds undocumented internal operators a denylist would miss', () => {
    const bypass = { $_internalSchemaXor: [{ $alwaysFalse: 1 }, { password: { $ne: null } }] };
    assert.equal(findOperatorKey(bypass), '$_internalSchemaXor');
    assert.equal(findOperatorKey({ filter: { $or: [{ $_internalSchemaCond: [] }] } }), '$or');
    assert.equal(findOperatorKey({ comment: { $comment: 'x' } }), '$comment');
});

test('finds operators inside arrays', () => {
    assert.equal(findOperatorKey({ filenames: ['a.pdf', { $gt: '' }] }), '$gt');
});

test('refuses nesting too deep to check', () => {
    let deep = { leaf: 'x' };
    for (let i = 0; i < 40; i++) deep = { next: deep };
    assert.equal(findOperatorKey(deep), '(nested too deep)');
});

test('lets ordinary input through, including $ inside values', () => {
    assert.equal(findOperatorKey(undefined), null);
    assert.equal(findOperatorKey('$ne'), null);
    assert.equal(findOperatorKey({}), null);
    assert.equal(findOperatorKey({ description: 'costs $5', price: '$10', tags: ['$', 'a$b'] }), null);
    assert.equal(findOperatorKey({ filenames: ['a.pdf', 'b.pdf'], meta: { a: { b: 1 } } }), null);
    assert.equal(findOperatorKey({ file: Buffer.from('$ne') }), null);
});

function run(req) {
    const out = { status: null, body: null, nextCalled: false };
    const res = {
        status(code) { out.status = code; return this; },
        json(body) { out.body = body; return this; },
    };
    const warn = console.warn;
    console.warn = () => {};
    try {
        rejectOperatorKeys(req, res, () => { out.nextCalled = true; });
    } finally {
        console.warn = warn;
    }
    return out;
}

test('middleware refuses a body or query with an operator key', () => {
    const body = run({ method: 'POST', path: '/api/confirm-upload', body: { fileHash: { $ne: null } }, query: {} });
    assert.equal(body.status, 400);
    assert.equal(body.nextCalled, false);
    assert.match(body.body.error, /\$/);

    const query = run({ method: 'GET', path: '/search', body: {}, query: { name: { $regex: '.' } } });
    assert.equal(query.status, 400);
    assert.equal(query.nextCalled, false);
});

test('middleware passes ordinary requests on', () => {
    const out = run({ method: 'POST', path: '/edit-file', body: { filename: 'x.pdf', description: '$5 off' }, query: { q: 'cmsc' } });
    assert.equal(out.nextCalled, true);
    assert.equal(out.status, null);
});
