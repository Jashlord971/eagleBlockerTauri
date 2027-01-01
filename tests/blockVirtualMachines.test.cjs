const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

test('Settings has a switch to block virtual machines', () => {
    const page = read('delaySettings.html');
    assert.match(page, /<h2>Block virtual machines<\/h2>/);
    assert.match(page, /<input type="checkbox" id="blockVirtualMachines">/);
    assert.match(read('settingKeys.js'), /const BLOCK_VMS_KEY = 'blockVirtualMachines';/);
    assert.match(read('delaySettings.js'), /initializeBlockSwitch\(BLOCK_VMS_KEY\)/);
});

test('the overlay says why a virtual machine was covered', () => {
    const script = read('overlayWindow.js');
    assert.match(script, /code === "virtual-machine"/);
    assert.match(script, /Virtual machines are blocked in your settings/);
});
