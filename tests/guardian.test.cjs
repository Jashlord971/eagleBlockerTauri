const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const clock = { now: 0, tick: null };
const sandbox = {
    module: { exports: {} },
    invoke: () => {},
    Date: { now: () => clock.now },
    setInterval: tick => { clock.tick = tick; return 1; },
    clearInterval: () => { clock.tick = null; },
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/guardian.js'), 'utf8'), sandbox);
const { guardianScreen, guardianWaiting, guardianTime, guardianClock, guardianTick } = sandbox.module.exports;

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

test('a stopped service does not stand in the way of turning protection on', () => {
    const screen = guardianScreen({ server: server({ locked: false }), computer: { problem: 'off', serviceOff: true } });
    assert.deepEqual(Array.from(screen.actions), ['setup']);
    assert.match(screen.notes.join(' '), /ask your permission/);
    assert.match(screen.notes.join(' '), /signs you out/);
});

test('a locked account with a stopped service keeps its usual actions', () => {
    const off = { problem: 'off', serviceOff: true };
    assert.deepEqual(actions({ server: server(), computer: off }), ['ask-delay']);
    assert.deepEqual(actions({ server: server({ request: { method: 'delay', ready: true } }), computer: off }), ['reveal', 'restore', 'renew', 'cancel']);
});

test('another problem does not offer to turn protection on', () => {
    assert.deepEqual(actions({ server: server({ locked: false }), computer: { problem: 'x', serviceOff: false } }), []);
});

test('a standard account that was never locked is offered nothing', () => {
    assert.deepEqual(actions({ server: server({ locked: false }), computer: computer({ locked: false }) }), []);
});

function popup(overview) {
    const node = tag => ({
        tag,
        children: [],
        listeners: {},
        style: {},
        hidden: false,
        checked: false,
        text: '',
        get textContent() { return this.text; },
        set textContent(value) { this.text = value; this.children = []; },
        appendChild(child) { this.children.push(child); },
        prepend(child) { this.children.unshift(child); },
        addEventListener(type, listener) { this.listeners[type] = listener; },
    });
    const ids = {};
    const asked = [];
    const answers = { guardian_switch: true, guardian_local: overview.computer, guardian_overview: overview };
    const page = {
        module: { exports: {} },
        invoke: async command => { asked.push(command); return answers[command]; },
        document: { getElementById: id => ids[id] || (ids[id] = node('div')), createElement: node },
        setInterval: () => 1,
        clearInterval() {},
        Date,
    };
    ids.guardianModal = node('div');
    ids.guardianModal.hidden = true;
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/guardian.js'), 'utf8'), page);
    return { ids, asked, ...page.module.exports };
}

test('an administrator sees the pop-up without waiting for the server', async () => {
    const shown = popup({ eligible: true, server: server({ locked: false }), computer: computer({ admin: true }) });
    await shown.openGuardian();
    assert.deepEqual(shown.asked, ['guardian_local']);
    assert.equal(shown.ids.guardianActions.children.length, 1);
});

test('a locked account still asks the server which buttons to offer', async () => {
    const shown = popup({ eligible: true, server: server(), computer: computer() });
    await shown.openGuardian();
    assert.deepEqual(shown.asked, ['guardian_local', 'guardian_overview']);
    assert.equal(shown.ids.guardianActions.children.length, 1);
});

test('the pop-up lists its notes as bullet points', async () => {
    const shown = popup({ eligible: true, server: server({ locked: false }), computer: computer({ admin: true }) });
    await shown.openGuardian();
    assert.equal(shown.ids.guardianModal.hidden, false);
    const list = shown.ids.guardianBody.children[0];
    assert.equal(list.tag, 'ul');
    assert.equal(list.children.length, 5);
    assert.ok(list.children.every(item => item.tag === 'li' && item.text.length < 100));
});

test('closing the pop-up hides it, removes what it showed and refreshes the switch', async () => {
    const shown = popup({ eligible: true, server: server(), computer: computer() });
    await shown.openGuardian();
    shown.ids.guardianPasswords.appendChild({});
    await shown.closeGuardian();
    assert.equal(shown.ids.guardianModal.hidden, true);
    assert.equal(shown.ids.guardianBody.children.length, 0);
    assert.equal(shown.ids.guardianPasswords.children.length, 0);
    assert.equal(shown.ids.uninstallProtection.checked, true);
});

test('waiting is described in words', () => {
    assert.equal(guardianWaiting(null), '');
    assert.match(guardianWaiting({ method: 'partner', ready: false }), /partner/);
    assert.match(guardianWaiting({ method: 'delay', ready: false, remainingMs: 90000 }), /1:30/);
    assert.equal(guardianTime(3 * 86400000), '3 days');
    assert.equal(guardianClock(2 * 3600000), '2 hours');
});

test('a countdown runs down and finishes once', () => {
    const shown = [];
    let finished = 0;
    clock.now = 1000;
    guardianTick(2000, left => shown.push(guardianClock(left)), () => finished++);
    clock.now = 2000;
    clock.tick();
    clock.now = 3500;
    clock.tick();
    assert.deepEqual(shown, ['0:02', '0:01', '0:00']);
    assert.equal(finished, 1);
    assert.equal(clock.tick, null);
});

test('protection warns about the sign out before it is turned on', () => {
    const screen = guardianScreen({ server: server({ locked: false }), computer: computer({ admin: true }) });
    assert.match(screen.notes.join(' '), /signs you out 60 seconds/);
});
