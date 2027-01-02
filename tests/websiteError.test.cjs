const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const settled = () => new Promise(resolve => setImmediate(resolve));

async function page(file, saveCommand) {
    const elements = {};
    const element = id => elements[id] ||= {
        value: '',
        textContent: '',
        style: {},
        listeners: {},
        appendChild() {},
        addEventListener(name, listener) { this.listeners[name] = listener; },
        focus() {},
    };
    let loaded;
    const alerts = [];
    const invoke = async command => {
        if (command === saveCommand) throw 'invalid website';
        return null;
    };
    const sandbox = vm.createContext({
        console: { error() {}, warn() {}, log() {} },
        alert: message => alerts.push(message),
        setInterval() {},
        window: {
            addEventListener(name, listener) { loaded = listener; },
            __TAURI__: { tauri: { invoke }, event: { listen() {} } },
        },
        document: {
            getElementById: element,
            querySelector: () => element('rows'),
            createElement: () => ({ style: {}, appendChild() {} }),
        },
    });
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../src', file), 'utf8'), sandbox);
    await loaded();
    element('add-btn').listeners.click();
    element('modal-input').value = 'not a site';
    await element('save-btn').listeners.click();
    await settled();
    return { element, alerts };
}

for (const [file, saveCommand] of [
    ['blockWebsites.js', 'add_block_website'],
    ['whitelistWebsites.js', 'check_whitelist_website'],
]) {
    test(`${file} keeps the pop-up open and shows the problem inside it`, async () => {
        const shown = await page(file, saveCommand);
        assert.equal(shown.element('modal').style.display, 'flex');
        assert.equal(shown.element('modal-input').value, 'not a site');
        assert.equal(shown.element('modal-error').style.display, 'block');
        assert.match(shown.element('modal-error').textContent, /valid website domain/);
        assert.deepEqual(shown.alerts, []);

        shown.element('modal-input').listeners.input();
        assert.equal(shown.element('modal-error').style.display, 'none');
    });
}
