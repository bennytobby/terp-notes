// The MongoDB driver must stay at 7.8.0 or later: older drivers can be sent to another host by a
// forged SRV record (GHSA-qmhq-mh7j-xr7c) or hand one user's reply to the next query after a
// timeoutMS timeout (GHSA-77w5-j825-v4qm). The repo has no lockfile, so this checks what installed.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createMongoClient, mongoClientOptions } = require('../utils/mongo-client');

function atLeast(version, [major, minor, patch]) {
    const [a, b, c] = version.split(/[.-]/).map(Number);
    if (a !== major) return a > major;
    if (b !== minor) return b > minor;
    return c >= patch;
}

test('installed mongodb driver has both fixes (7.8.0 or later)', () => {
    const { version } = require('mongodb/package.json');
    assert.ok(atLeast(version, [7, 8, 0]), `mongodb ${version} is below 7.8.0`);
});

test('session store loads and accepts the shared client', () => {
    const { MongoStore } = require('connect-mongo');
    assert.equal(typeof MongoStore?.create, 'function');
    const store = MongoStore.create({ clientPromise: new Promise(() => {}), dbName: 'unused', autoRemove: 'disabled' });
    assert.ok(store);
});

// These build the same client server.js builds (nothing connects) and read the options the driver
// will actually use, from both places a timeout could come from: the app's code and the
// MONGO_CONNECTION_STRING it's deployed with.
test("the app's client runs without timeoutMS, which caused the reply leak", () => {
    const options = mongoClientOptions({ MONGO_MAX_POOL: '4' });
    assert.ok(!('timeoutMS' in options) && !('timeoutMode' in options), 'the app passes a driver-wide timeout');

    const client = createMongoClient('mongodb://127.0.0.1:27017/', { MONGO_MAX_POOL: '4' });
    assert.equal(client.options.maxPoolSize, 4);
    assert.equal(client.options.serverSelectionTimeoutMS, 8_000);
    assert.equal(client.options.timeoutMS, undefined);
});

test('a timeoutMS in the deployed connection string has no effect', (t) => {
    t.mock.method(process, 'emitWarning', () => {}); // the driver warns that the option is ignored
    const client = createMongoClient('mongodb://127.0.0.1:27017/?timeoutMS=5000', {});
    assert.equal(client.options.timeoutMS, undefined);
});

test('a timeoutMode in the deployed connection string is refused, not used', () => {
    assert.throws(() => createMongoClient('mongodb://127.0.0.1:27017/?timeoutMode=iterable', {}), /unsupported options/);
});
