const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

test('the notice explains that staying open is part of app protection', () => {
    const page = read('closeNotice.html');
    assert.match(page, /Settings and App Protection is on, so this window cannot be closed/);
    assert.match(page, /part of protecting the app/);
    assert.match(page, /<script src="closeNotice\.js"><\/script>/);
});

test('OK closes only the notice', () => {
    const calls = [];
    let click;
    vm.runInNewContext(read('closeNotice.js'), {
        document: { getElementById: () => ({ addEventListener: (_, handler) => { click = handler; } }) },
        window: { __TAURI__: { tauri: { invoke: command => calls.push(command) } } },
    });
    click();
    assert.deepEqual(calls, ['close_invoking_window']);
});
