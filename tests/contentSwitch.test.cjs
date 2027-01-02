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

async function settingsScreen({ strict = false, changed = true, unlocked = false, pending = false } = {}) {
    const choices = ['lenient', 'strict'].map(value => ({
        value,
        checked: false,
        addEventListener(type, listener) { this.choose = listener; },
    }));
    const notice = { textContent: '', hidden: true };
    const confirm = { disabled: false, addEventListener(type, listener) { this.click = listener; } };
    const calls = [];
    const invoke = async (name, args = {}) => {
        calls.push([name, args]);
        const answers = {
            is_dns_strict: strict,
            set_dns_level: changed,
            read_preference: unlocked,
            get_change_status: { isChanging: pending },
        };
        return answers[name];
    };
    const sandbox = {
        window: { __TAURI__: { tauri: { invoke }, event: { listen() {} } }, addEventListener() {} },
        document: {
            querySelectorAll: () => choices,
            getElementById: id => ({ dnsLevelNotice: notice, dnsLevelConfirm: confirm })[id] || null,
            addEventListener() {},
        },
        invoke,
        setInterval() {},
    };
    vm.runInNewContext(read('delaySettings.js').replace('void init();', ''), sandbox);
    await sandbox.initializeDnsLevel();
    const pick = async value => {
        calls.length = 0;
        choices.forEach(choice => { choice.checked = choice.value === value; });
        await choices.find(choice => choice.value === value).choose();
        await settle();
    };
    const choose = async value => {
        await pick(value);
        await confirm.click();
        await settle();
    };
    const called = name => calls.filter(([call]) => call === name).map(([, args]) => ({ ...args }));
    return { choices, notice, confirm, pick, choose, called };
}

test('the DNS level lives in Settings and shows less strict by default', async () => {
    assert.match(read('delaySettings.html'), /name="dnsLevel" value="lenient"/);
    assert.ok(!read('mainConfig.js').includes('Finish turning on'));
    assert.ok(!read('mainConfig.js').includes('turn_on_dns'));
    const shown = await settingsScreen();
    assert.deepEqual(shown.choices.map(choice => choice.checked), [true, false]);
});

test('picking a level changes nothing until it is confirmed', async () => {
    const shown = await settingsScreen();
    assert.equal(shown.confirm.disabled, true);
    await shown.pick('strict');
    assert.equal(shown.confirm.disabled, false);
    assert.deepEqual(shown.called('set_dns_level'), []);
    await shown.pick('lenient');
    assert.equal(shown.confirm.disabled, true);
});

test('confirming a level saves it without asking anything', async () => {
    const shown = await settingsScreen();
    await shown.choose('strict');
    assert.deepEqual(shown.called('set_dns_level'), [{ isStrict: true }]);
    assert.deepEqual(shown.called('open_dialog'), []);
});

test('loosening that has to wait opens the delay dialog and stays strict', async () => {
    const shown = await settingsScreen({ strict: true, changed: false });
    await shown.choose('lenient');
    assert.deepEqual(shown.called('set_dns_level'), [{ isStrict: false }]);
    assert.equal(shown.called('open_dialog')[0].key, 'dnsLenient');
    assert.deepEqual(shown.choices.map(choice => choice.checked), [false, true]);
});

test('a waiting or finished delay is explained', async () => {
    assert.match((await settingsScreen({ strict: true, pending: true })).notice.textContent, /waiting/);
    assert.match((await settingsScreen({ strict: true, unlocked: true })).notice.textContent, /delay has passed/);
});

test('the main screen has one switch for content protection and DNS', () => {
    const page = read('index.html');
    assert.ok(!page.includes('id="enableProtectiveDNS"'));
    assert.match(page, /id="blockSettingsSwitch"/);
    assert.match(page, /id="dnsButton"/);
});

test('turning it on does so at once, with no level dialog', async () => {
    const shown = await screen();
    assert.equal(shown.element('content').checked, false);
    await shown.toggle();
    assert.equal(shown.called('turn_on_content_protection').length, 1);
    assert.deepEqual(shown.called('open_dialog'), []);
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
    assert.equal(shown.element('settingsButton').textContent, undefined);
    await shown.toggle();
    assert.deepEqual(shown.called('turn_off_without_delay'), ['dns']);
});

test('content protection left on without DNS shows as on with no extra button', async () => {
    const shown = await screen({ content: true });
    assert.equal(shown.element('content').checked, true);
    assert.equal(shown.element('settingsButton').textContent, undefined);
});

test('once the delay has passed, flipping it removes the protection', async () => {
    const shown = await screen({ content: true, dns: true, settingsUnlocked: true, dnsUnlocked: true });
    assert.equal(shown.element('settingsButton').textContent, 'Remove lock');
    await shown.toggle();
    assert.deepEqual(shown.called('stop_settings_and_app_protection'), [undefined]);
});
