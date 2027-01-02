const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');
const settle = () => new Promise(resolve => setImmediate(resolve));

async function confirm(key, started) {
    const elements = {};
    const element = id => elements[id] || (elements[id] = {
        textContent: '',
        style: {},
        listeners: {},
        addEventListener(type, listener) { this.listeners[type] = listener; },
    });
    const calls = [];
    let requested = false;
    const invoke = async command => {
        calls.push(command);
        if (command === 'request_change') requested = true;
        if (command === 'get_change_status') {
            return requested && started ? { isChanging: true, timeRemaining: 180000, currentTimeout: 180000 } : {};
        }
        return command === 'get_change_approval' ? 'ask' : null;
    };
    vm.runInNewContext(read('countdown.js') + read('confirmModal.js'), {
        window: { __TAURI__: { tauri: { invoke }, event: {} }, location: { search: `?key=${key}` } },
        document: { getElementById: element },
        URLSearchParams,
        setInterval: () => 1,
        clearInterval() {},
        setTimeout() {},
        console,
    });
    await settle();
    element('confirmBtn').listeners.click();
    await settle();
    return { element, calls };
}

test('confirming an uninstall shows that the countdown started', async () => {
    const { element, calls } = await confirm('uninstallPermit', true);
    assert.ok(!calls.includes('close_invoking_window'));
    assert.equal(element('progressTitle').textContent, 'Countdown started');
    assert.equal(element('progressContainer').style.display, 'block');
    assert.equal(element('timeRemaining').innerText, '3m');
    assert.equal(element('cancelBtnForProgressBar').textContent, 'Cancel countdown');
    assert.ok(!calls.includes('cancel_countdown_timer'));
});

test('the popup closes when no countdown is running', async () => {
    const { calls } = await confirm('uninstallPermit', false);
    assert.ok(calls.includes('close_invoking_window'));
});

test('other changes still close the popup once confirmed', async () => {
    const { calls } = await confirm('logout', true);
    assert.ok(calls.includes('close_invoking_window'));
});

test('pop-ups with an X have no second button for closing', () => {
    assert.doesNotMatch(read('confirmDialog.html'), />\s*Close\s*</);
    for (const page of ['blockApps', 'appLimits']) {
        assert.match(read(`${page}.html`), /id="closeAppModal"/);
        assert.doesNotMatch(read(`${page}.html`), /cancelSelectionBtn/);
        assert.doesNotMatch(read(`${page}.js`), /cancelSelectionBtn/);
    }
});
