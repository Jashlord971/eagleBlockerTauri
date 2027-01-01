const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const sandbox = { module: { exports: {} } };
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../src/release.js'), 'utf8'), sandbox);
const { releaseScreen } = sandbox.module.exports;

const buttons = (status, waited) => Array.from(releaseScreen(status, waited).buttons);
const delay = { method: 'delay', totalMs: 120000, remainingMs: 120000, ready: false };

const problemShown = problem => {
    const panel = { textContent: '', notes: [], appendChild(note) { this.notes.push(note); } };
    sandbox.document = { createElement: () => ({}) };
    sandbox.module.exports.showReleaseProblem(panel, problem);
    return panel.notes.map(note => [note.className, note.textContent]);
};

test('a failed status check shows the real error in red', () => {
    assert.deepEqual(problemShown('The server could not be reached'), [
        ['error', 'Could not check whether this account can be freed: The server could not be reached'],
    ]);
});

test('a sign-in that was never refused shows no extra error', () => {
    assert.deepEqual(problemShown('Press Continue with Google first'), []);
});

test('nothing is offered when the account is not held elsewhere', () => {
    assert.deepEqual(buttons({ held: false }), []);
});

test('a held account can be freed, and a partner asked when there is one', () => {
    assert.deepEqual(buttons({ held: true, hasPartner: false, request: null }), ['free']);
    assert.deepEqual(buttons({ held: true, hasPartner: true, request: null }), ['free', 'partner']);
});

test('the wait fills the bar and can be cancelled', () => {
    const half = releaseScreen({ held: true, request: delay }, 60000);
    assert.equal(half.progress, 0.5);
    assert.match(half.text, /1 min/);
    assert.deepEqual(Array.from(half.buttons), ['cancel']);
});

test('a finished wait tells the user to sign in', () => {
    const done = releaseScreen({ held: true, request: delay }, 120000);
    assert.match(done.text, /Continue with Google/);
    assert.equal(done.progress, null);
});
