const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const sandbox = { module: { exports: {} }, invoke: () => {} };
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/guardian.js'), 'utf8'), sandbox);
const { guardianScreen, guardianWaiting, guardianTime } = sandbox.module.exports;

const actions = overview => Array.from(guardianScreen(overview).actions);
const server = (extra = {}) => ({ locked: true, hasPartner: false, request: null, ...extra });
const computer = (extra = {}) => ({ admin: false, locked: true, other_admins: [], ...extra });

test('an administrator is offered protection and warned about other administrators', () => {
    const screen = guardianScreen({ server: server({ locked: false }), computer: computer({ admin: true, other_admins: ['PC\\Sam'] }) });
    assert.deepEqual(Array.from(screen.actions), ['setup']);
    assert.match(screen.notes.join(' '), /PC\\Sam/);
});

test('a locked account may only ask, wait, then use the release', () => {
    const locked = request => ({ server: server({ hasPartner: true, request }), computer: computer() });
    assert.deepEqual(actions(locked(null)), ['ask-delay', 'ask-partner']);
    assert.deepEqual(actions(locked({ method: 'delay', ready: false, remainingMs: 1 })), ['cancel']);
    assert.deepEqual(actions(locked({ method: 'delay', ready: true })), ['reveal', 'restore', 'renew', 'cancel']);
});

test('the password can still be asked for when the service is gone', () => {
    const screen = guardianScreen({ server: server(), computer: { problem: 'off' } });
    assert.deepEqual(Array.from(screen.actions), ['ask-delay']);
});

test('a standard account that was never locked is offered nothing', () => {
    assert.deepEqual(actions({ server: server({ locked: false }), computer: computer({ locked: false }) }), []);
});

test('waiting is described in words', () => {
    assert.equal(guardianWaiting(null), '');
    assert.match(guardianWaiting({ method: 'partner', ready: false }), /partner/);
    assert.match(guardianWaiting({ method: 'delay', ready: false, remainingMs: 90000 }), /2 min/);
    assert.equal(guardianTime(3 * 86400000), '3 days');
});
