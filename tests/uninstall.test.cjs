const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const settled = () => new Promise(resolve => setImmediate(resolve));

async function dashboard(delay) {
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
        return command === 'get_delay_time_out' ? delay : null;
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

test('with a delay, uninstalling asks through the delayed change dialog', async () => {
    const page = await dashboard(180000);
    assert.deepEqual(page.calls, [['get_delay_time_out', undefined], ['open_dialog', 'uninstallPermit']]);
});

test('with no delay, there is nothing to wait for', async () => {
    const page = await dashboard(0);
    assert.deepEqual(page.calls, [['get_delay_time_out', undefined]]);
    assert.match(page.element('message').textContent, /Windows Settings/);
});
