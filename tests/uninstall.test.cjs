const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const settled = () => new Promise(resolve => setImmediate(resolve));

async function dashboard(allowed) {
    const calls = [];
    const elements = {};
    const element = id => elements[id] ||= {
        hidden: true,
        textContent: '',
        listeners: {},
        addEventListener(name, listener) { this.listeners[name] = listener; },
    };
    const invoke = async (command, args) => {
        calls.push([command, args?.key]);
        return command === 'open_uninstall_page' ? allowed : null;
    };
    const sandbox = vm.createContext({
        URLSearchParams,
        setInterval,
        clearInterval,
        window: {
            location: { search: '' },
            __TAURI__: { tauri: { invoke }, event: { listen() {} } },
        },
        document: { getElementById: element, querySelectorAll: () => [], addEventListener() {} },
    });
    for (const file of ['settingKeys.js', 'dashboard.js']) {
        vm.runInContext(fs.readFileSync(path.join(__dirname, '../src', file), 'utf8'), sandbox);
    }
    await settled();
    calls.length = 0;
    await element('uninstallButton').listeners.click();
    await settled();
    return { calls, element };
}

test('while uninstalling is not allowed yet, it asks through the delayed change dialog', async () => {
    const page = await dashboard(false);
    assert.deepEqual(page.calls, [['open_uninstall_page', undefined], ['open_dialog', 'uninstallPermit']]);
});

test('once uninstalling is allowed, it goes to the Windows page and says nothing', async () => {
    const page = await dashboard(true);
    assert.deepEqual(page.calls, [['open_uninstall_page', undefined]]);
    assert.equal(page.element('message').textContent, '');
});
