const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

function node(tag) {
    let text = '';
    return {
        tag,
        children: [],
        listeners: {},
        style: {},
        value: '',
        get textContent() { return text; },
        set textContent(value) {
            text = value;
            this.children = [];
        },
        appendChild(child) { this.children.push(child); return child; },
        addEventListener(name, listener) { this.listeners[name] = listener; },
    };
}

function all(root) {
    return [root, ...root.children.flatMap(all)];
}

function texts(root) {
    return all(root).map(item => item.textContent).filter(Boolean);
}

const account = () => ({
    lastSeenAt: 1,
    settings: { delayTimeOut: 180000, watchdogService: true, blockSettingsSwitch: false },
    lists: { blockedWebsites: ['a.com'], blockedApps: [{ processName: 'Game.exe', displayName: 'Game' }] },
    apps: [{ processName: 'chat.exe', displayName: 'Chat', path: 'C:\\chat.exe' }],
});

async function editor({ found = account(), fail = false, last = null } = {}) {
    const calls = [];
    let queue = [...((found && found.pending) || [])];
    const messages = [];
    const timers = [];
    const root = node('div');
    const sandbox = vm.createContext({
        document: { createElement: node },
        setTimeout: callback => timers.push(callback),
        duration: ms => `${ms} ms`,
        dayNames: days => days,
    });
    for (const file of ['settingKeys.js', 'appIcon.js', 'menteeEditor.js']) vm.runInContext(source(file), sandbox);
    const made = vm.runInContext('createMenteeEditor', sandbox)({
        root,
        person: { uid: 'sam', email: 'sam@example.com' },
        say: message => messages.push(message),
        invoke: async (command, args) => {
            calls.push([command, JSON.parse(JSON.stringify(args))]);
            if (command === 'mentee_account') return found && { ...found, pending: [...queue] };
            if (command === 'saved_mentee') return last;
            if (fail) throw new Error('offline');
            if (command === 'change_for_mentee') queue.push(...args.edits.map((edit, index) => ({ id: `n${index}`, edit })));
            if (command === 'cancel_mentee_change') queue = queue.filter(item => item.id !== args.id);
            return null;
        },
    });
    await made.refresh();
    const click = label => all(root).find(item => item.tag === 'button' && item.textContent === label).listeners.click();
    return { made, root, calls, messages, timers, click, draft: () => JSON.parse(JSON.stringify(made.draft())) };
}

test('the mentee screen has the Android sections and no focus activities', async () => {
    const page = await editor();
    const shown = texts(page.root);
    for (const title of ['Settings', 'Blocked websites and apps', 'Allowed websites', 'App limits']) {
        assert.ok(shown.includes(title), title);
    }
    assert.ok(!shown.some(text => /focus/i.test(text)));
    assert.ok(shown.includes('a.com'));
    assert.ok(shown.includes('Game'));
});

test('a partner can ask for Protective Service at once, without Save', async () => {
    const page = await editor();
    await page.click('Ask them to turn it on');
    assert.deepEqual(page.calls.at(-1), ['turn_on_for_mentee', { uid: 'sam', settingId: 'protectiveService' }]);
    assert.match(page.messages.at(-1), /^Asked/);
    assert.deepEqual(page.draft(), []);
});

test('there is nothing to ask for when Protective Service is already on', async () => {
    const found = account();
    found.settings.protectiveService = true;
    const page = await editor({ found });
    assert.ok(!texts(page.root).includes('Ask them to turn it on'));
});

test('changes wait for Save and are then sent together', async () => {
    const page = await editor();
    page.made.edit({ type: 'switch', key: 'blockSettingsSwitch', on: true });
    page.click('Remove');
    assert.equal(page.calls.length, 1);
    assert.ok(texts(page.root).includes('2 unsaved changes'));

    await page.made.save();

    assert.deepEqual(page.calls[1], ['change_for_mentee', {
        uid: 'sam',
        edits: [
            { type: 'switch', key: 'blockSettingsSwitch', on: true },
            { type: 'website', site: 'a.com', allowed: false, add: false },
        ],
    }]);
    assert.deepEqual(page.draft(), []);
    assert.ok(texts(page.root).includes('2 changes waiting for their computer.'));
    assert.ok(texts(page.root).includes('Pending removal'));
});

const pendingDelay = () => ({ ...account(), pending: [{ id: 'p1', edit: { type: 'delay', ms: 3600000 } }] });

test('a waiting change shows as pending with the value still in force, after reopening too', async () => {
    const page = await editor({ found: pendingDelay() });
    await page.made.reopen();
    assert.ok(texts(page.root).includes('Pending (now 180000 ms)'));
    assert.ok(texts(page.root).includes('1 change waiting for their computer.'));
});

test('opening a mentee shows the last copy without asking the server', async () => {
    const page = await editor({ last: account() });
    page.calls.length = 0;
    await page.made.reopen();
    assert.deepEqual(page.calls.map(([command]) => command), ['saved_mentee']);
    assert.ok(texts(page.root).includes('a.com'));
});

test('a mentee with no copy yet waits for the listener instead of fetching too', async () => {
    const page = await editor();
    page.calls.length = 0;
    await page.made.reopen();
    assert.deepEqual(page.calls.map(([command]) => command), ['saved_mentee']);
});

test('the mentee is fetched if the listener brings nothing', async () => {
    const page = await editor();
    page.calls.length = 0;
    await page.made.reopen();
    await page.timers[0]();
    assert.deepEqual(page.calls.map(([command]) => command), ['saved_mentee', 'mentee_account']);
});

test('nothing more is fetched once the listener has drawn the screen', async () => {
    const page = await editor();
    await page.made.reopen();
    await page.made.refresh();
    page.calls.length = 0;
    await page.timers[0]();
    assert.deepEqual(page.calls, []);
});

test('a waiting change can be cancelled', async () => {
    const page = await editor({ found: pendingDelay() });
    await page.click('Cancel');
    assert.deepEqual(page.calls.find(([command]) => command === 'cancel_mentee_change')[1], { uid: 'sam', id: 'p1' });
    assert.ok(!texts(page.root).some(text => text.startsWith('Pending')));
});

test('a change their computer could not apply is shown', async () => {
    const failed = [{ edit: { type: 'switch', key: 'screenCaptureProtection', on: true }, message: 'Screen: denied' }];
    const page = await editor({ found: { ...account(), failed } });
    assert.ok(texts(page.root).includes('Could not apply. Screen: denied'));
});

test('a change that is undone is not sent', async () => {
    const page = await editor();
    page.made.edit({ type: 'delay', ms: 3600000 });
    page.made.edit({ type: 'delay', ms: 180000 });
    assert.deepEqual(page.draft(), []);
});

test('changes are kept when sending fails', async () => {
    const page = await editor({ fail: true });
    page.made.edit({ type: 'switch', key: 'screenCaptureProtection', on: true });
    await page.made.save();
    assert.equal(page.draft().length, 1);
    assert.equal(page.messages.at(-1), 'Error: offline');
});

test('a computer that has shared nothing says so', async () => {
    const page = await editor({ found: null });
    assert.ok(texts(page.root).includes('Their computer has not shared anything yet.'));
});

test('stopping as a partner asks first', () => {
    const script = source('dashboard.js');
    assert.match(script, /Yes, stop/);
    assert.ok(script.indexOf("invoke('stop_mentoring'") > script.indexOf("button('Yes, stop'"));
});
