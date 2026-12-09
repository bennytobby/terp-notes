// The MongoDB driver must stay at 7.8.0 or later: older drivers can be sent to another host by a
// forged SRV record (GHSA-qmhq-mh7j-xr7c) or hand one user's reply to the next query after a
// timeoutMS timeout (GHSA-77w5-j825-v4qm). The repo has no lockfile, so this checks what installed.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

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

test('the app never sets timeoutMS, which caused the reply leak', () => {
    const root = path.join(__dirname, '..');
    const files = ['server.js', ...['utils', 'middleware', 'models', 'integrations']
        .flatMap(dir => fs.readdirSync(path.join(root, dir), { recursive: true })
            .filter(name => String(name).endsWith('.js'))
            .map(name => path.join(dir, String(name))))];
    for (const file of files) {
        const source = fs.readFileSync(path.join(root, file), 'utf8');
        assert.doesNotMatch(source, /\btimeoutMS\b|\btimeoutMode\b/, `${file} sets a driver-wide timeout`);
    }
});
