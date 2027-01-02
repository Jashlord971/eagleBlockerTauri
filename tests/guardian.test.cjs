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

function storage() {
    const kept = new Map();
    return {
        getItem: key => (kept.has(key) ? kept.get(key) : null),
        setItem: (key, value) => kept.set(key, String(value)),
        removeItem: key => kept.delete(key),
    };
}

function popup(overview, localStorage = storage()) {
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
    const fail = {};
    const answers = { guardian_switch: true, guardian_local: overview.computer, guardian_overview: overview };
    const page = {
        module: { exports: {} },
        invoke: async command => {
            asked.push(command);
            if (command === fail.command) throw 'only from an installed copy';
            return answers[command];
        },
        document: { getElementById: id => ids[id] || (ids[id] = node('div')), createElement: node },
        setInterval: () => 1,
        clearInterval() {},
        Date,
        localStorage,
    };
    ids.guardianModal = node('div');
    ids.guardianModal.hidden = true;
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/guardian.js'), 'utf8'), page);
    return { ids, asked, fail, answers, ...page.module.exports };
}

const lockedOverview = (extra = {}) => ({ eligible: true, server: server(extra), computer: computer() });

test('getting admin rights back closes the pop-up instead of offering to turn protection on', async () => {
    const shown = popup(lockedOverview({ request: { method: 'delay', ready: true, remainingMs: 0 } }));
    await shown.openGuardian();
    const restore = shown.ids.guardianActions.children.find(button => button.text === 'Make me an administrator again');
    shown.answers.guardian_switch = false;
    await restore.listeners.click();
    assert.ok(shown.asked.includes('guardian_computer'));
    assert.equal(shown.ids.guardianModal.hidden, true);
    assert.equal(shown.ids.guardianActions.children.length, 0);
    assert.equal(shown.ids.uninstallProtection.checked, false);
});

test('a saved delay choice starts the release without a pop-up', async () => {
    const shown = popup(lockedOverview({ hasPartner: true }));
    shown.answers.get_change_approval = 'delay';
    await shown.turnOffGuardian();
    assert.ok(shown.asked.includes('guardian_server'));
    assert.equal(shown.ids.guardianModal.hidden, true);
});

test('a saved partner choice asks the partner and shows that it is waiting', async () => {
    const shown = popup(lockedOverview({ hasPartner: true }));
    shown.answers.get_change_approval = 'partner';
    await shown.turnOffGuardian();
    assert.ok(shown.asked.includes('guardian_server'));
    assert.equal(shown.ids.guardianModal.hidden, false);
});

test('with no saved choice, or a request already waiting, the pop-up opens and nothing is asked', async () => {
    for (const [choice, extra] of [
        ['ask', {}],
        ['delay', { request: { method: 'delay', ready: false, remainingMs: 5000, totalMs: 10000 } }],
        ['partner', { hasPartner: false }],
    ]) {
        const shown = popup(lockedOverview(extra));
        shown.answers.get_change_approval = choice;
        await shown.turnOffGuardian();
        assert.ok(!shown.asked.includes('guardian_server'));
        assert.equal(shown.ids.guardianModal.hidden, false);
    }
});

test('a release that cannot be asked for opens the pop-up with the problem', async () => {
    const shown = popup(lockedOverview());
    shown.answers.get_change_approval = 'delay';
    shown.fail.command = 'guardian_server';
    await shown.turnOffGuardian();
    assert.equal(shown.ids.guardianModal.hidden, false);
    assert.equal(shown.ids.guardianMessage.className, 'warning');
});

test('with a partner it is radios and a Confirm button, like other changes', async () => {
    const shown = popup(lockedOverview({ hasPartner: true }));
    await shown.openGuardian();
    const confirm = shown.ids.guardianActions.children[0];
    assert.equal(confirm.text, 'Confirm');
    assert.equal(confirm.disabled, true);
    const radio = shown.ids.guardianBody.children[1].children[0];
    assert.equal(radio.type, 'radio');
    radio.listeners.change();
    assert.equal(confirm.disabled, false);
});

test('a running delay shows how far along it is', async () => {
    const request = { method: 'delay', ready: false, remainingMs: 45000, totalMs: 180000 };
    const shown = popup(lockedOverview({ request }));
    await shown.openGuardian();
    const track = shown.ids.guardianBody.children[2];
    assert.equal(track.className, 'guardianTrack');
    assert.equal(track.children[0].style.width, '75%');
});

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

test('opening never says it is loading', async () => {
    const shown = popup({ eligible: true, server: server(), computer: computer() });
    const opening = shown.openGuardian();
    assert.equal(shown.ids.guardianMessage.textContent, '');
    await opening;
    assert.equal(shown.ids.guardianMessage.textContent, '');
});

test('the reminder to tick the box is shown in red', async () => {
    const shown = popup({ eligible: true, server: server({ locked: false }), computer: computer({ admin: true }) });
    await shown.openGuardian();
    await shown.ids.guardianActions.children[0].listeners.click();
    assert.equal(shown.ids.guardianMessage.textContent, 'Tick the box first.');
    assert.equal(shown.ids.guardianMessage.className, 'warning');
    assert.ok(!shown.asked.includes('guardian_computer'));
    assert.match(fs.readFileSync(path.join(__dirname, '../src/index.html'), 'utf8'), /#guardianBox \.warning \{\s*color: #ff6b6b;/);
});

test('an error from a button is shown in red', async () => {
    const shown = popup({ eligible: true, server: server({ locked: false }), computer: computer({ admin: true }) });
    await shown.openGuardian();
    shown.ids.guardianBody.children[1].children[0].checked = true;
    shown.ids.guardianAgree = shown.ids.guardianBody.children[1].children[0];
    shown.fail.command = 'guardian_computer';
    await shown.ids.guardianActions.children[0].listeners.click();
    assert.equal(shown.ids.guardianMessage.textContent, 'only from an installed copy');
    assert.equal(shown.ids.guardianMessage.className, 'warning');
});

test('a problem reading this PC is shown in red, but a stopped service is not an error', async () => {
    const broken = popup({ eligible: true, server: server({ locked: false }), computer: { problem: 'x', serviceOff: false } });
    await broken.openGuardian();
    assert.equal(broken.ids.guardianBody.children[0].children[0].className, 'warning');
    const off = popup({ eligible: true, server: server({ locked: false }), computer: { problem: 'off', serviceOff: true } });
    await off.openGuardian();
    assert.ok(off.ids.guardianBody.children[0].children.every(item => item.className !== 'warning'));
});

test('what was loaded beforehand is on screen the moment the pop-up opens', async () => {
    for (const overview of [
        { eligible: true, server: server({ locked: false }), computer: computer({ admin: true }) },
        { eligible: true, server: server(), computer: computer() },
        { eligible: true, server: server(), computer: { problem: 'off', serviceOff: true } },
    ]) {
        const shown = popup(overview);
        await shown.prefetchGuardian();
        const opening = shown.openGuardian();
        assert.equal(shown.ids.guardianBody.children[0].tag, 'ul');
        assert.equal(shown.ids.guardianActions.children.length, 1);
        await opening;
    }
});

test('a ticked box is not cleared when the fresh answer is the same', async () => {
    const shown = popup({ eligible: true, server: server({ locked: false }), computer: computer({ admin: true }) });
    await shown.prefetchGuardian();
    const opening = shown.openGuardian();
    const label = shown.ids.guardianBody.children[1];
    await opening;
    assert.equal(shown.ids.guardianBody.children[1], label);
});

test('what was saved is shown on the next start before anything is asked', async () => {
    const saved = storage();
    const overview = { eligible: true, server: server(), computer: computer() };
    await popup(overview, saved).prefetchGuardian();
    const next = popup(overview, saved);
    const opening = next.openGuardian();
    assert.equal(next.ids.guardianActions.children.length, 1);
    await opening;
});

test('a damaged saved copy is ignored', async () => {
    const saved = storage();
    saved.setItem('guardianOverview', '{not json');
    const shown = popup({ eligible: true, server: server(), computer: computer() }, saved);
    await shown.openGuardian();
    assert.equal(shown.ids.guardianActions.children.length, 1);
});

test('the sign-in screen clears the saved copy', async () => {
    const saved = storage();
    saved.setItem('guardianOverview', 'x');
    let start;
    const node = { addEventListener() {} };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/signIn.js'), 'utf8'), {
        localStorage: saved,
        window: { __TAURI__: { tauri: { invoke: async () => null } }, location: { replace() {} }, addEventListener: (type, run) => { if (type === 'DOMContentLoaded') start = run; } },
        document: { getElementById: () => node },
    });
    await start().catch(() => {});
    assert.equal(saved.getItem('guardianOverview'), null);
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
