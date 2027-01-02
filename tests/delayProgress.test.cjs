const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = file => fs.readFileSync(path.join(__dirname, '../src', file), 'utf8');
const source = read('countdown.js') + read('delaySettings.js').replace('void init();', '');

function bar(timeRemaining, total) {
    const elements = {};
    const element = id => elements[id] || (elements[id] = { style: {}, innerText: '' });
    const sandbox = {
        window: { __TAURI__: { tauri: { invoke: async () => null } }, addEventListener() {} },
        document: { getElementById: element, addEventListener() {} },
        setInterval() {},
        clearInterval() {},
        Date: { now: () => 0 },
    };
    vm.runInNewContext(source, sandbox);
    sandbox.showProgressBar(timeRemaining, total);
    return { width: element('progressBar').style.width, text: element('timeRemaining').innerText };
}

test('the bar fills by the share of the wait already served', () => {
    assert.deepEqual(bar(45000, 180000), { width: '75%', text: '45s' });
});

test('an unknown total starts the bar empty instead of breaking it', () => {
    assert.deepEqual(bar(45000, null), { width: '0%', text: '45s' });
    assert.deepEqual(bar(45000, undefined), { width: '0%', text: '45s' });
});

test('more time left than the total never gives a negative width', () => {
    assert.equal(bar(300000, 180000).width, '0%');
});
