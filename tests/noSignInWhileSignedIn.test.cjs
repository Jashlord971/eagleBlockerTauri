const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = file => fs.readFileSync(path.join(__dirname, '../src', file), 'utf8');

test('a PC with an account goes to the main page, whatever the address says', async () => {
    for (const search of ['', '?upgrade=1']) {
        let loaded;
        const replaced = [];
        vm.runInNewContext(source('signIn.js'), {
            URLSearchParams,
            window: {
                location: { search, replace: page => replaced.push(page) },
                addEventListener: (_, listener) => { loaded = listener; },
                __TAURI__: { tauri: { invoke: async () => ({ uid: null }) } },
            },
        });
        await loaded();
        assert.deepEqual(replaced, ['index.html']);
    }
});

test('the dashboard offers no way to sign in without logging out', () => {
    for (const file of ['dashboard.html', 'dashboard.js']) {
        assert.ok(!source(file).includes('signIn.html'), file);
    }
});
