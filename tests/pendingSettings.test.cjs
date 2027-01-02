const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

async function card(status) {
    const node = () => ({
        style: {},
        children: [],
        listeners: {},
        appendChild(child) { this.children.push(child); },
        addEventListener(type, listener) { this.listeners[type] = listener; },
    });
    const controls = node();
    const holder = node();
    holder.querySelectorAll = () => [controls];
    const calls = [];
    let reloaded = 0;
    let refreshed = 0;
    const sandbox = {
        window: {
            __TAURI__: {
                tauri: { invoke: async (command, args) => { calls.push([command, args.settingId]); return command === 'get_change_status' ? status : true; } },
                event: { listen() {} },
            },
            location: { reload: () => reloaded++ },
        },
        document: { getElementById: () => ({ closest: () => holder }), createElement: node },
        Date: { now: () => 0 },
        setInterval: () => 1,
        clearInterval() {},
        setTimeout() {},
    };
    vm.runInNewContext(read('countdown.js') + read('delaySettings.js').replace('void init();', ''), sandbox);
    sandbox.keepCurrent(async () => { refreshed++; });
    refreshed = 0;
    await sandbox.showPendingChange('dnsLenient', 'dnsLevelConfirm');
    return { holder, controls, calls, reloaded: () => reloaded, refreshed: () => refreshed };
}

test('a waiting change replaces the choices with its progress bar', async () => {
    const shown = await card({ isChanging: true, timeRemaining: 45000, delayTimeOutAtTimeOfChange: 180000 });
    assert.equal(shown.controls.style.display, 'none');
    const [label, track, cancel] = shown.holder.children[0].children;
    assert.match(label.textContent, /45s/);
    assert.equal(track.children[0].style.width, '75%');
    await cancel.listeners.click();
    assert.deepEqual(shown.calls.at(-1), ['cancel_countdown_timer', 'dnsLenient']);
    assert.equal(shown.refreshed(), 1);
    assert.equal(shown.reloaded(), 0);
});

test('a change waiting on the partner can be cancelled, with no bar', async () => {
    const shown = await card({ isChanging: true, awaitingPartner: true });
    const [label, cancel] = shown.holder.children[0].children;
    assert.match(label.textContent, /partner/);
    await cancel.listeners.click();
    assert.deepEqual(shown.calls.at(-1), ['cancel_request', 'dnsLenient']);
});

test('with nothing waiting the setting is left as it is', async () => {
    const shown = await card({ isChanging: false });
    assert.equal(shown.holder.children.length, 0);
    assert.equal(shown.controls.style.display, undefined);
});

test('every setting that can wait on the delay shows its progress', () => {
    const source = read('delaySettings.js');
    for (const pair of [
        "['overlayTimeout', 'overlayTimeout']",
        "['changeApproval', 'changeApprovalConfirm']",
        "['dnsLenient', 'dnsLevelConfirm']",
        '[NEW_INSTALLS_KEY, NEW_INSTALLS_KEY]',
        '[BLOCK_VMS_KEY, BLOCK_VMS_KEY]',
    ]) {
        assert.ok(source.includes(pair), pair);
    }
});
