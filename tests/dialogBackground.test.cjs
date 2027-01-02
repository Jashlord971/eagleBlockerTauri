const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const read = name => fs.readFileSync(path.join(__dirname, '../src', name), 'utf8');

test('every dialog window is filled with its own colour, with no white edge', () => {
    for (const [page, colour] of [['confirmDialog.html', '#ffffff'], ['closeNotice.html', '#0047AB']]) {
        const rule = read(page).match(/(?:^|\n)\s*body\s*\{([^}]*)\}/);
        assert.ok(rule, `${page} has no body rule`);
        assert.match(rule[1], /margin:\s*0;/, page);
        assert.ok(rule[1].includes(`background-color: ${colour};`), page);
    }
});

test('the confirmation dialog stands apart from the blue main window and has no cancel button', () => {
    const page = read('confirmDialog.html');
    assert.ok(!page.includes('id="cancelBtn"'));
    assert.ok(!page.includes('id="partnerBtn"'));
    assert.equal(page.match(/type="radio" name="method"/g).length, 2);
});
