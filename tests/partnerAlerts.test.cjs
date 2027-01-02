const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const element = () => ({ addEventListener() {} });
const sandbox = vm.createContext({
    URLSearchParams,
    window: { location: { search: '' }, __TAURI__: { tauri: { invoke: async () => null }, event: { listen() {} } } },
    document: { getElementById: element, querySelectorAll: () => [], addEventListener() {} },
});
for (const file of ['settingKeys.js', 'dashboard.js']) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../src', file), 'utf8'), sandbox);
}
const describe = action => sandbox.describe({ action, fromEmail: 'sam@example.com' });

test('a request for Protective Service asks, and other remote switches still report', () => {
    const note = settingId => ({ action: 'turn_on', settingId, fromEmail: 'sam@example.com' });
    assert.equal(sandbox.describe(note('protectiveService')), 'sam@example.com asks you to turn on Protective Service.');
    assert.match(sandbox.describe(note('screenCaptureProtection')), /turned on/);
});

test('the alerts about a mentee computer are worded', () => {
    assert.match(describe('not_seen'), /sam@example\.com's computer has not been seen for 3 days/);
    assert.match(describe('seen_again'), /seen again/);
    assert.match(describe('app_removed'), /uninstall of Eagle Blocker was started/);
});
