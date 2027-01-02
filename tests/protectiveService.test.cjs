const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

test('Protective Service is the first switch on the main screen', () => {
    const first = read('index.html').match(/<input type="checkbox" id="([^"]+)"/)[1];
    assert.equal(first, 'protectiveService');
    assert.match(read('settingKeys.js'), /const SERVICE_KEY = 'protectiveService';/);
});

test('the other switches check for the service before turning on', () => {
    const screen = read('mainConfig.js');
    for (const input of ['contentSwitch', 'screenSwitch']) {
        assert.ok(screen.includes(`withProtectiveService(${input},`), input);
    }
});

test('Settings and App Protection turns on without asking for the service first', () => {
    const screen = read('mainConfig.js');
    assert.ok(!screen.includes('withProtectiveService(watchdogSwitch,'));
    assert.match(screen, /void invoke\('start_watchdog'\)/);
});

test('the override instructions name the account and the 3 day limit', () => {
    const sandbox = {
        window: { __TAURI__: { event: {}, tauri: {} } },
        document: { addEventListener() {} },
    };
    vm.runInNewContext(read('overlayWindow.js'), sandbox);
    const help = sandbox.parachuteHelp('ann@example.com');
    assert.match(help, /ann@example\.com/);
    assert.match(help, /3 days, or until the service is restored/);
    assert.match(sandbox.parachuteHelp(null), /only be issued to a signed-in account/);
});

test('the code box stays hidden until the screen is told to show it', () => {
    assert.match(read('overlayWindow.html'), /<div id="parachute" style="display: none;/);
    assert.match(read('overlayWindow.js'), /if\(!info\.available\)\{\s*return;/);
});

test('the overlay offers to restore a stopped service without a wait', () => {
    const overlay = read('overlayWindow.js');
    assert.match(overlay, /code === "service-down"/);
    assert.match(overlay, /invoke\('restore_service'\)/);
    assert.match(overlay, /appInfo\.code === 'service-down'\)\{\s*reveal\(\)/);
});
