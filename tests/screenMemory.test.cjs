const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');
const settle = () => new Promise(resolve => setImmediate(resolve));

function classes(...start) {
    const set = new Set(start);
    return {
        contains: name => set.has(name),
        add: name => set.add(name),
        remove: name => set.delete(name),
        toggle: (name, on) => on ? set.add(name) : set.delete(name),
    };
}

function store() {
    const held = {};
    return { getItem: key => held[key] ?? null, setItem: (key, value) => { held[key] = value; } };
}

function memoryScript() {
    const sandbox = { window: {}, document: {}, setTimeout, clearTimeout };
    vm.runInNewContext(read('screenMemory.js'), sandbox);
    return sandbox;
}

const drawn = (checked, ...names) => {
    const node = { checked, textContent: '', style: {}, classList: classes(...names) };
    return { node, page: { querySelectorAll: () => [node] } };
};

const PARTS = [['.row', ['checked', 'textContent', 'isHidden']]];

test('a screen is painted the way it was left', () => {
    const { screenMemory } = memoryScript();
    const kept = store();
    const first = drawn(true, 'is-hidden');
    first.node.textContent = 'Remove lock';
    screenMemory('home', PARTS, first.page, kept).keep();

    const next = drawn(false);
    assert.equal(screenMemory('home', PARTS, next.page, kept).restore(), true);
    assert.equal(next.node.checked, true);
    assert.equal(next.node.textContent, 'Remove lock');
    assert.equal(next.node.classList.contains('is-hidden'), true);
});

test('a screen not seen yet is left as drawn', () => {
    const { screenMemory } = memoryScript();
    const next = drawn(false);
    assert.equal(screenMemory('home', PARTS, next.page, store()).restore(), false);
    assert.equal(next.node.checked, false);
});

test('a painted screen takes no clicks until it has been confirmed', async () => {
    const { openRemembered } = memoryScript();
    const page = { body: { inert: false, classList: classes() } };
    const leaving = [];
    const view = { addEventListener: (type, listener) => leaving.push([type, listener]) };
    let confirm;
    const memory = { restore: () => true, keep() {} };
    const opened = openRemembered(memory, () => new Promise(resolve => { confirm = resolve; }), page, view);

    assert.equal(page.body.inert, true);
    assert.equal(page.body.classList.contains('restoring'), true);
    assert.deepEqual(leaving, []);

    confirm();
    await opened;
    assert.equal(page.body.inert, false);
    assert.equal(page.body.classList.contains('restoring'), false);
    assert.deepEqual(leaving, [['pagehide', memory.keep]]);
});

test('a screen with nothing remembered is never blocked', async () => {
    const { openRemembered } = memoryScript();
    const page = { body: { inert: false, classList: classes() } };
    const opened = openRemembered({ restore: () => false, keep() {} }, async () => {}, page, { addEventListener() {} });
    assert.equal(page.body.inert, false);
    await opened;
});

test('a change heard on the main screen updates it without reloading', async () => {
    const preferences = { screen: false };
    const heard = {};
    const elements = {};
    const element = id => elements[id] || (elements[id] = {
        checked: false,
        addEventListener() {},
        classList: classes('is-hidden'),
    });
    let reloads = 0;
    const invoke = async (name, args = {}) => name === 'read_preference' ? preferences[args.key] || false : null;
    const sandbox = {
        window: {
            __TAURI__: { tauri: { invoke }, event: { listen: (name, handler) => { heard[name] = handler; } } },
            location: { reload: () => reloads++ },
            addEventListener() {},
        },
        document: { getElementById: element },
        SERVICE_KEY: 'service',
        OVERLAY_KEY: 'overlay',
        PROTECTIVE_DNS_KEY: 'dns',
        CONTENT_KEY: 'content',
        WATCHDOG_KEY: 'watchdog',
        SCREEN_KEY: 'screen',
    };
    vm.runInNewContext(read('mainConfig.js'), sandbox);
    await sandbox.initializeScreenCaptureProtection();
    sandbox.listenForRefresh();
    sandbox.listenForTimerUpdate();

    preferences.screen = true;
    await heard['preferences-updated']();
    await settle();
    assert.equal(element('screen').checked, true);

    preferences.screen = false;
    await heard['timer-updated']();
    await settle();
    assert.equal(element('screen').checked, false);
    assert.equal(reloads, 0);
});

test('neither the main screen nor Settings reloads itself, and both remember', () => {
    for (const [script, page] of [['mainConfig.js', 'index.html'], ['delaySettings.js', 'delaySettings.html']]) {
        assert.ok(!read(script).includes('location.reload'), script);
        assert.match(read(script), /openRemembered\(screenMemory\(/);
        assert.match(read(page), /screenMemory\.js/);
    }
});
