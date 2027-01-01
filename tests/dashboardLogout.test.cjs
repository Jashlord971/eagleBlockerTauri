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
    const invoke = async command => {
        calls.push(command);
        if (command === 'get_delay_time_out') return delay;
        if (command === 'log_out_without_delay') return delay === 0;
        return null;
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
    const click = async id => {
        await element(id).listeners.click();
        await settled();
    };
    calls.length = 0;
    return { calls, element, click };
}

test('with no delay, logging out asks first', async () => {
    const page = await dashboard(0);
    await page.click('logoutButton');
    assert.equal(page.element('deleteDialog').hidden, false);
    assert.equal(page.element('logoutConfirmButton').hidden, false);
    assert.equal(page.element('deleteConfirmButton').hidden, true);
    assert.deepEqual(page.calls, ['get_delay_time_out']);

    await page.click('deleteCancelButton');
    assert.equal(page.element('deleteDialog').hidden, true);
    assert.ok(!page.calls.includes('log_out_without_delay'));
});

test('confirming logs out', async () => {
    const page = await dashboard(0);
    await page.click('logoutButton');
    await page.click('logoutConfirmButton');
    assert.equal(page.element('deleteDialog').hidden, true);
    assert.deepEqual(page.calls, ['get_delay_time_out', 'log_out_without_delay']);
});

test('with a delay, the delay dialog opens instead', async () => {
    const page = await dashboard(60000);
    await page.click('logoutButton');
    assert.equal(page.element('deleteDialog').hidden, true);
    assert.deepEqual(page.calls, ['get_delay_time_out', 'open_dialog']);
});
