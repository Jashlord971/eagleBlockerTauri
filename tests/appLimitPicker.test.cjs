const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../src/appLimits.js'), 'utf8');

function node(tag) {
    let text = '';
    let html = '';
    return {
        tag,
        children: [],
        style: {},
        dataset: {},
        get textContent() { return text; },
        set textContent(value) {
            text = value;
            this.children = [];
        },
        get innerHTML() { return html; },
        set innerHTML(value) {
            html = value;
            this.children = [];
        },
        appendChild(child) { this.children.push(child); return child; },
    };
}

const all = root => [root, ...root.children.flatMap(all)];
const settle = () => new Promise(resolve => setImmediate(resolve));

async function picker() {
    const calls = [];
    const elements = {};
    const element = id => elements[id] || (elements[id] = node('div'));
    const sandbox = vm.createContext({
        window: {
            addEventListener() {},
            __TAURI__: {
                tauri: {
                    invoke: async (command, args) => {
                        calls.push([command, args && JSON.parse(JSON.stringify(args))]);
                        if (command === 'get_all_installed_apps') {
                            return [
                                { processName: 'chat.exe', displayName: 'Chat' },
                                { processName: 'game.exe', displayName: 'Game' },
                            ];
                        }
                        if (command === 'get_block_data') return {};
                        if (command === 'get_app_usage') return { seconds: {} };
                        return null;
                    },
                },
                event: { listen() {} },
            },
        },
        document: {
            getElementById: element,
            createElement: node,
            createTextNode: () => node('text'),
            querySelector: () => null,
        },
        createAppIcon: () => node('img'),
        console,
    });
    vm.runInContext(source, sandbox);
    sandbox.openAppPicker();
    await settle();
    const choices = () => all(element('appList')).filter(item => item.tag === 'input');
    const shown = () => ['appPickStep', 'appLimitStep'].filter(id => element(id).style.display === 'block');
    return { calls, element, choices, shown };
}

test('only one app can be chosen, and Confirm waits for it', async () => {
    const page = await picker();
    assert.deepEqual(page.choices().map(choice => [choice.type, choice.name]), [['radio', 'appToLimit'], ['radio', 'appToLimit']]);
    assert.equal(page.element('confirmAppBtn').disabled, true);
    page.element('confirmAppBtn').onclick();
    assert.deepEqual(page.shown(), ['appPickStep']);

    page.choices()[1].onchange();
    assert.equal(page.element('confirmAppBtn').disabled, false);
});

test('days and hours are on a second page, and only that app is limited', async () => {
    const page = await picker();
    page.choices()[1].onchange();
    page.element('confirmAppBtn').onclick();
    assert.deepEqual(page.shown(), ['appLimitStep']);
    assert.equal(page.element('newLimitTitle').textContent, 'Daily limit for Game');
    assert.ok(!page.calls.some(([command]) => command === 'set_app_limit'));

    page.element('saveNewLimitBtn').onclick();
    await settle();
    const saved = page.calls.filter(([command]) => command === 'set_app_limit');
    assert.deepEqual(saved.map(([, args]) => args), [{ processName: 'game.exe', displayName: 'Game', minutes: 60, days: 'TTTTTTT' }]);
    assert.equal(page.element('appSelectionModal').style.display, 'none');
});

test('Back returns to the list without saving and keeps the choice', async () => {
    const page = await picker();
    page.choices()[0].onchange();
    page.element('confirmAppBtn').onclick();
    page.element('backToAppsBtn').onclick();
    assert.deepEqual(page.shown(), ['appPickStep']);
    assert.ok(!page.calls.some(([command]) => command === 'set_app_limit'));

    page.element('appSearchInput').value = '';
    page.element('appSearchInput').oninput();
    assert.equal(page.choices()[0].checked, true);
});
