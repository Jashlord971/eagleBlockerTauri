const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

async function screen(answer) {
    const elements = {};
    const element = id => elements[id] || (elements[id] = {
        checked: false,
        hidden: true,
        listeners: {},
        addEventListener(type, listener) { this.listeners[type] = listener; },
        classList: {
            add: () => { elements[id].hidden = true; },
            remove: () => { elements[id].hidden = false; },
        },
    });
    const visited = [];
    const opened = [];
    const sandbox = {
        window: {
            __TAURI__: { tauri: { invoke: async () => answer() }, event: {} },
            location: { assign: page => visited.push(page) },
            addEventListener() {},
        },
        document: { getElementById: element },
        openGuardian: () => opened.push('open'),
        turnOffGuardian: () => opened.push('turn off'),
        closeGuardian: () => opened.push('close'),
        prefetchGuardian: () => {},
    };
    vm.runInNewContext(read('mainConfig.js'), Object.assign(sandbox, {
        SERVICE_KEY: '', OVERLAY_KEY: '', PROTECTIVE_DNS_KEY: '', CONTENT_KEY: '', WATCHDOG_KEY: '', SCREEN_KEY: '',
    }));
    await sandbox.initializeUninstallProtection();
    return { input: element('uninstallProtection'), row: element('uninstallProtectionRow'), close: element('guardianClose'), visited, opened };
}

test('the switch is hidden unless signed in with Google', async () => {
    assert.equal((await screen(() => null)).row.hidden, true);
    assert.equal((await screen(() => { throw new Error('offline'); })).row.hidden, true);
});

test('the switch shows whether protection is on', async () => {
    const on = await screen(() => true);
    assert.equal(on.row.hidden, false);
    assert.equal(on.input.checked, true);
    assert.equal((await screen(() => false)).input.checked, false);
});

test('flipping the switch keeps its state and stays on the same page, on or off', async () => {
    for (const state of [true, false]) {
        const shown = await screen(() => state);
        shown.input.checked = !state;
        shown.input.listeners.change();
        shown.close.listeners.click();
        assert.equal(shown.input.checked, state);
        assert.deepEqual(shown.visited, []);
        assert.deepEqual(shown.opened, [state ? 'turn off' : 'open', 'close']);
    }
});

test('uninstall protection lives on the main screen only', () => {
    assert.ok(!read('dashboard.html').includes('guardian'));
    assert.ok(!read('dashboard.js').includes('Guardian'));
    assert.match(read('index.html'), /id="guardianModal" hidden/);
    assert.match(read('index.html'), /src="guardian.js"/);
});
