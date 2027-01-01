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
        classList: { remove: () => { elements[id].hidden = false; } },
    });
    const visited = [];
    const sandbox = {
        window: {
            __TAURI__: { tauri: { invoke: async () => answer() }, event: {} },
            location: { assign: page => visited.push(page) },
            addEventListener() {},
        },
        document: { getElementById: element },
    };
    vm.runInNewContext(read('mainConfig.js'), Object.assign(sandbox, {
        SERVICE_KEY: '', OVERLAY_KEY: '', PROTECTIVE_DNS_KEY: '', CONTENT_KEY: '', WATCHDOG_KEY: '', SCREEN_KEY: '',
    }));
    await sandbox.initializeUninstallProtection();
    return { input: element('uninstallProtection'), row: element('uninstallProtectionRow'), visited };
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

test('flipping the switch keeps its state and opens the protection screen', async () => {
    for (const state of [true, false]) {
        const shown = await screen(() => state);
        shown.input.checked = !state;
        shown.input.listeners.change();
        assert.equal(shown.input.checked, state);
        assert.deepEqual(shown.visited, ['dashboard.html?view=guardian']);
    }
});

test('the Dashboard no longer lists uninstall protection', () => {
    assert.ok(!read('dashboard.html').includes('guardianOption'));
    assert.ok(!read('dashboard.js').includes('guardianOption'));
    assert.match(read('dashboard.html'), /id="view-guardian"/);
});
