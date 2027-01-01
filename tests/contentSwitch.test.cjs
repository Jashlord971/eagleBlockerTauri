const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

const settle = () => new Promise(resolve => setImmediate(resolve));

async function screen(preferences = {}, answers = {}) {
    const elements = {};
    const element = id => elements[id] || (elements[id] = {
        checked: false,
        hidden: true,
        listeners: {},
        addEventListener(type, listener) { this.listeners[type] = listener; },
        classList: {
            add: () => { elements[id].hidden = true; },
            remove: () => { elements[id].hidden = false; },
            toggle() {},
        },
    });
    const calls = [];
    const invoke = async (name, args = {}) => {
        calls.push([name, args.settingId || args.kind || args.key]);
        if (name === 'read_preference') {
            return preferences[args.key] || false;
        }
        if (name in answers) {
            return answers[name];
        }
        return name === 'is_dns_made_safe' || name === 'may_turn_on_content_protection';
    };
    const sandbox = {
        window: {
            __TAURI__: { tauri: { invoke }, event: {} },
            location: { reload() {} },
            addEventListener() {},
        },
        document: { getElementById: element },
        setInterval() {},
        SERVICE_KEY: 'service',
        OVERLAY_KEY: 'overlay',
        PROTECTIVE_DNS_KEY: 'dns',
        CONTENT_KEY: 'content',
        WATCHDOG_KEY: 'watchdog',
        SCREEN_KEY: 'screen',
    };
    vm.runInNewContext(read('mainConfig.js'), sandbox);
    await sandbox.initializeContentProtection();
    await settle();

    const toggle = async () => {
        calls.length = 0;
        element('content').checked = !element('content').checked;
        await element('content').listeners.change();
        await settle();
    };
    const called = name => calls.filter(([call]) => call === name).map(([, detail]) => detail);
    return { element, toggle, called };
}

test('the main screen has one switch for content protection and DNS', () => {
    const page = read('index.html');
    assert.ok(!page.includes('id="enableProtectiveDNS"'));
    assert.match(page, /id="blockSettingsSwitch"/);
    assert.match(page, /id="dnsButton"/);
});

test('turning it on asks for the DNS level', async () => {
    const shown = await screen();
    assert.equal(shown.element('content').checked, false);
    await shown.toggle();
    assert.deepEqual(shown.called('open_dialog'), ['dns']);
});

test('turning it on without Settings and App Protection explains why not', async () => {
    const shown = await screen({}, { may_turn_on_content_protection: false });
    await shown.toggle();
    assert.equal(shown.element('contentNotice').hidden, false);
    assert.equal(shown.element('content').checked, false);
    assert.deepEqual(shown.called('open_dialog'), []);
});

test('turning it off when both are on asks for one change', async () => {
    const shown = await screen({ content: true, dns: true });
    await shown.toggle();
    assert.deepEqual(shown.called('turn_off_without_delay'), ['content']);
    assert.equal(shown.element('content').checked, true);
});

test('DNS left on by itself still shows as on and can be turned off', async () => {
    const shown = await screen({ dns: true });
    assert.equal(shown.element('content').checked, true);
    assert.equal(shown.element('settingsButton').textContent, 'Finish turning on');
    await shown.toggle();
    assert.deepEqual(shown.called('turn_off_without_delay'), ['dns']);
});

test('content protection left on without DNS offers to finish', async () => {
    const shown = await screen({ content: true });
    assert.equal(shown.element('content').checked, true);
    assert.equal(shown.element('settingsButton').textContent, 'Finish turning on');
});

test('once the delay has passed, flipping it removes the protection', async () => {
    const shown = await screen({ content: true, dns: true, settingsUnlocked: true, dnsUnlocked: true });
    assert.equal(shown.element('settingsButton').textContent, 'Remove lock');
    await shown.toggle();
    assert.deepEqual(shown.called('stop_settings_and_app_protection'), [undefined]);
});

test('the DNS dialog turns on the whole of content protection', () => {
    assert.match(read('dnsConfirmationModal.js'), /invoke\('turn_on_content_protection', \{isStrict\}\)/);
});
