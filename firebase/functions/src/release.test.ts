import test from 'node:test';
import assert from 'node:assert/strict';
import { SETTING_ID, DEFAULT_DELAY_MS, handle } from './release';

const NOW = 1_000_000;
const HOUR = 3_600_000;

function fakeDatabase(tree: any) {
  const walk = (path: string) =>
    path.split('/').reduce((node: any, key) => (node == null ? null : node[key]), tree) ?? null;
  return {
    tree,
    async get(path: string) {
      return structuredClone(walk(path));
    },
    async update(changes: Record<string, unknown>) {
      for (const [path, value] of Object.entries(changes)) {
        const keys = path.split('/');
        const last = keys.pop() as string;
        let node = tree;
        for (const key of keys) node = node[key] ??= {};
        if (value === null) delete node[last];
        else node[last] = structuredClone(value);
      }
    },
  };
}

type Fake = ReturnType<typeof fakeDatabase>;

const heldElsewhere = (extra: object = {}) =>
  fakeDatabase({ users: { me: { device: { id: 'old' }, settings: { delayTimeOutMs: HOUR } } }, ...extra });

const google = { uid: 'me', token: { email: 'me@example.com', firebase: { sign_in_provider: 'google.com' } } };

const call = (db: Fake, data: object, now = NOW, auth: any = google) =>
  handle({ db, auth, now }, { deviceId: 'new', ...data });

test('the account is freed only after the saved delay', async () => {
  const db = heldElsewhere();
  assert.deepEqual(await call(db, { action: 'claim' }), { freed: false });
  const asked = await call(db, { action: 'ask', method: 'delay' });
  assert.deepEqual(asked.request, { method: 'delay', totalMs: HOUR, remainingMs: HOUR, ready: false });
  assert.deepEqual(await call(db, { action: 'claim' }, NOW + HOUR - 1), { freed: false });
  assert.equal(db.tree.users.me.device.id, 'old');
  assert.deepEqual(await call(db, { action: 'claim' }, NOW + HOUR), { freed: true });
  assert.equal(db.tree.users.me.device, undefined);
  assert.equal(db.tree.moves.me, undefined);
});

test('a missing delay falls back to the default', async () => {
  const db = fakeDatabase({ users: { me: { device: { id: 'old' } } } });
  const asked = await call(db, { action: 'ask', method: 'delay' });
  assert.equal(asked.request.totalMs, DEFAULT_DELAY_MS);
});

test('a longer delay applies at once and a shorter one waits out the old one', async () => {
  const db = heldElsewhere();
  const report = (ms: number, at = NOW) => call(db, { action: 'delay', deviceId: 'old', ms }, at);
  assert.deepEqual(await report(HOUR), { ms: HOUR });
  assert.deepEqual(await report(2 * HOUR), { ms: 2 * HOUR });
  assert.deepEqual(await report(0), { ms: 2 * HOUR });
  assert.deepEqual(await report(0, NOW + HOUR), { ms: 2 * HOUR });
  assert.equal(db.tree.delays.me.next.at, NOW + 2 * HOUR);
  db.tree.users.me.settings.delayTimeOutMs = 0;
  assert.equal((await call(db, { action: 'ask', method: 'delay' }, NOW + HOUR)).request.totalMs, 2 * HOUR);
  assert.deepEqual(await report(0, NOW + 2 * HOUR), { ms: 0 });
});

test('only the PC holding the account may change the delay', async () => {
  const db = heldElsewhere();
  await assert.rejects(call(db, { action: 'delay', ms: 0 }), /Another PC/);
  await assert.rejects(call(db, { action: 'delay', deviceId: 'old', ms: -1 }), /not allowed/);
});

test('once the wait is over, a sign-in from any PC frees the account', async () => {
  const db = heldElsewhere();
  await call(db, { action: 'ask', method: 'delay' });
  assert.deepEqual(await call(db, { action: 'claim', deviceId: 'third' }, NOW + HOUR - 1), { freed: false });
  assert.deepEqual(await call(db, { action: 'claim', deviceId: 'third' }, NOW + HOUR), { freed: true });
  assert.equal(db.tree.users.me.device, undefined);
});

test('a request lapses when a different PC has taken the account since', async () => {
  const db = heldElsewhere();
  await call(db, { action: 'ask', method: 'delay' });
  db.tree.users.me.device.id = 'moved';
  assert.deepEqual(await call(db, { action: 'claim' }, NOW + HOUR), { freed: false });
});

test('the partner can approve, and only the partner', async () => {
  const db = heldElsewhere({ partnerships: { me: { partnerUid: 'pat' } } });
  await call(db, { action: 'ask', method: 'partner' });
  const { id } = db.tree.moves.me;
  assert.equal(db.tree.notifications.pat[id].settingId, SETTING_ID);
  const reply = (fromUid: string) => ({
    fromUid,
    action: 'change',
    isRequest: false,
    requestId: id,
    settingId: SETTING_ID,
    response: true,
  });
  db.tree.notifications.me = { n: reply('me') };
  assert.deepEqual(await call(db, { action: 'claim' }), { freed: false });
  db.tree.notifications.me = { n: reply('pat') };
  assert.deepEqual(await call(db, { action: 'claim' }), { freed: true });
});

test('cancelling withdraws the request and the partner notification', async () => {
  const db = heldElsewhere({ partnerships: { me: { partnerUid: 'pat' } } });
  await call(db, { action: 'ask', method: 'partner' });
  const { id } = db.tree.moves.me;
  await assert.rejects(call(db, { action: 'ask', method: 'delay' }), /already waiting/);
  assert.equal((await call(db, { action: 'cancel' })).request, null);
  assert.equal(db.tree.notifications.pat[id], undefined);
});

test('bad callers and requests are refused', async () => {
  const db = heldElsewhere();
  const password = { uid: 'me', token: { firebase: { sign_in_provider: 'password' } } };
  await assert.rejects(call(db, { action: 'claim' }, NOW, password), /Google/);
  await assert.rejects(call(db, { action: 'toString' }), /Unknown/);
  await assert.rejects(call(db, { action: 'claim', deviceId: '' }), /identified/);
  await assert.rejects(call(db, { action: 'ask', method: 'partner' }), /partner/);
  await assert.rejects(call(db, { action: 'ask', method: 'delay', deviceId: 'old' }), /already sign in/);
});
