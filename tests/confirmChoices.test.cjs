const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../src/confirmModal.js'), 'utf8');
const settle = () => new Promise(resolve => setImmediate(resolve));

async function open({ account = { uid: 'someone' }, approval = 'ask', refuse } = {}) {
    const elements = {};
    const element = id => elements[id] || (elements[id] = {
        textContent: '',
        className: '',
        checked: false,
        disabled: false,
        style: { display: id === 'choices' ? 'none' : '' },
        listeners: {},
        addEventListener(type, listener) { this.listeners[type] = listener; },
    });
    const requests = [];
    const invoke = async (command, args) => {
        if (command === 'request_change') {
            requests.push(args.method);
            if (refuse) throw refuse;
        }
        if (command === 'get_account') return account;
        if (command === 'get_change_approval') return approval;
        return command === 'get_change_status' ? {} : null;
    };
    vm.runInNewContext(source, {
        window: { __TAURI__: { tauri: { invoke }, event: {} }, location: { search: '?key=logout' } },
        document: { getElementById: element },
        URLSearchParams,
        setTimeout() {},
        console,
    });
    await settle();
    const click = async () => {
        element('confirmBtn').listeners.click();
        await settle();
    };
    const pick = id => {
        element(id).checked = true;
        element(id).listeners.change();
    };
    return { element, requests, click, pick };
}

test('with a Google account, confirm waits until one of the two options is picked', async () => {
    const dialog = await open();
    assert.equal(dialog.element('choices').style.display, '');
    assert.equal(dialog.element('confirmBtn').disabled, true);
    assert.deepEqual(dialog.requests, []);
    dialog.pick('partnerChoice');
    assert.equal(dialog.element('confirmBtn').disabled, false);
    await dialog.click();
    assert.deepEqual(dialog.requests, ['partner']);
});

test('picking the delay asks for the delay', async () => {
    const dialog = await open();
    dialog.pick('delayChoice');
    await dialog.click();
    assert.deepEqual(dialog.requests, ['delay']);
});

test('without an account there is nothing to pick and confirm uses the delay', async () => {
    const dialog = await open({ account: null });
    assert.equal(dialog.element('choices').style.display, 'none');
    assert.equal(dialog.element('confirmBtn').disabled, false);
    await dialog.click();
    assert.deepEqual(dialog.requests, ['delay']);
});

test('a refused request shows in red and can be changed', async () => {
    const dialog = await open({ refuse: 'No partner yet.' });
    dialog.pick('partnerChoice');
    await dialog.click();
    assert.equal(dialog.element('confirmBody').className, 'error');
    assert.match(dialog.element('confirmBody').textContent, /No partner yet\./);
    assert.equal(dialog.element('delayChoice').disabled, false);
    assert.equal(dialog.element('confirmBtn').disabled, false);
});
