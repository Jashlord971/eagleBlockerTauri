const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { MAX_PENDING, seal, open, handle, holds } = require('./guardian');

const KEY = crypto.randomBytes(32);
const secretText = KEY.toString('base64');
const PASSWORD = 'Aa1!aaaaaaaaaaaaaaaaaaaa';
const NEWER = 'Bb2?bbbbbbbbbbbbbbbbbbbb';
const HOUR = 60 * 60 * 1000;

const google = uid => ({ uid, token: { email: `${uid}@example.com`, firebase: { sign_in_provider: 'google.com' } } });

function fakeDatabase(initial = {}) {
  const tree = structuredClone(initial);
  return {
    tree,
    async get(path) {
      const found = path.split('/').reduce((node, part) => (node ? node[part] : undefined), tree);
      return found === undefined ? null : structuredClone(found);
    },
    async update(changes) {
      for (const [path, value] of Object.entries(changes)) {
        const parts = path.split('/');
        const last = parts.pop();
        let node = tree;
        for (const part of parts) node = node[part] = node[part] || {};
        if (value === null) delete node[last];
        else node[last] = structuredClone(value);
      }
    },
  };
}

const call = (db, data, now = 0, uid = 'me') => handle({ db, secretText, auth: google(uid), now }, data);

async function lockedWith(db, delayMs = HOUR, password = PASSWORD, now = 0) {
  const { id } = await call(db, { action: 'stage', password }, now);
  await call(db, { action: 'promote', id, delayMs }, now);
}

const partnered = () => fakeDatabase({ partnerships: { me: { partnerUid: 'pat', partnerEmail: 'pat@example.com' } } });

const reply = (request, extra = {}) => ({
  fromUid: 'pat',
  action: 'change',
  isRequest: false,
  settingId: 'guardianRelease',
  requestId: request,
  response: true,
  ...extra,
});

test('only a Google sign-in may use it', async () => {
  const db = fakeDatabase();
  const password = { uid: 'me', token: { firebase: { sign_in_provider: 'password' } } };
  for (const auth of [null, password]) {
    await assert.rejects(handle({ db, secretText, auth, now: 0 }, { action: 'status' }), /sign-in|Sign in/);
  }
  await assert.rejects(call(db, { action: 'constructor' }), /Unknown action/);
  await assert.rejects(handle({ db, secretText: '', auth: google('me'), now: 0 }, { action: 'status' }), /server key/);
});

test('a password is stored sealed and opens only for its own account', async () => {
  const db = fakeDatabase();
  await call(db, { action: 'stage', password: PASSWORD });
  assert.ok(!JSON.stringify(db.tree).includes(PASSWORD));
  const sealed = seal(KEY, 'me', PASSWORD);
  assert.equal(open(KEY, 'me', sealed), PASSWORD);
  assert.throws(() => open(KEY, 'someone-else', sealed));
});

test('a staged password moves up only when it is confirmed', async () => {
  const db = fakeDatabase();
  const { id } = await call(db, { action: 'stage', password: PASSWORD });
  assert.equal(db.tree.guardian.me.active, undefined);
  await assert.rejects(call(db, { action: 'promote', id: 'wrong', delayMs: 0 }), /waiting to be confirmed/);
  await call(db, { action: 'promote', id, delayMs: HOUR });
  assert.equal(open(KEY, 'me', db.tree.guardian.me.active.sealed), PASSWORD);
  assert.equal(db.tree.guardian.me.pending, undefined);
});

test('the delay is timed by the server and cannot be shortened while locked', async () => {
  const db = fakeDatabase();
  await lockedWith(db, HOUR);
  await lockedWith(db, 0, NEWER);
  assert.equal(db.tree.guardian.me.delayMs, HOUR);
  await call(db, { action: 'ask', method: 'delay' }, 1000);
  await assert.rejects(call(db, { action: 'release' }, 1000 + HOUR - 1), /not released/);
  const { passwords } = await call(db, { action: 'release' }, 1000 + HOUR);
  assert.deepEqual(passwords, [NEWER, PASSWORD]);
});

test('an unconfirmed newer password is released along with the confirmed one', async () => {
  const db = fakeDatabase();
  await lockedWith(db, 0);
  await call(db, { action: 'stage', password: NEWER });
  await call(db, { action: 'ask', method: 'delay' });
  assert.deepEqual((await call(db, { action: 'release' })).passwords, [PASSWORD, NEWER]);
});

test('nothing is released without a request', async () => {
  const db = fakeDatabase();
  await lockedWith(db, 0);
  await assert.rejects(call(db, { action: 'release' }), /not released/);
  await assert.rejects(call(db, { action: 'close' }), /not released/);
});

test('only the current partner approving this request releases it', async () => {
  const db = partnered();
  await lockedWith(db);
  await call(db, { action: 'ask', method: 'partner' });
  const { id } = db.tree.guardian.me.request;
  assert.equal(db.tree.notifications.pat[id].settingId, 'guardianRelease');
  for (const note of [reply(id, { fromUid: 'mallory' }), reply('other'), reply(id, { response: false }), reply(id, { settingId: 'x' })]) {
    db.tree.notifications.me = { n: note };
    await assert.rejects(call(db, { action: 'release' }), /not released/);
  }
  db.tree.notifications.me = { n: reply(id) };
  assert.deepEqual((await call(db, { action: 'release' })).passwords, [PASSWORD]);
});

test('a partner added or swapped after locking cannot release the password', async () => {
  const late = fakeDatabase();
  await lockedWith(late);
  late.tree.partnerships = { me: { partnerUid: 'second-account' } };
  await lockedWith(late, HOUR, NEWER);
  assert.equal((await call(late, { action: 'status' })).hasPartner, false);
  await assert.rejects(call(late, { action: 'ask', method: 'partner' }), /when you locked/);

  const swapped = partnered();
  await lockedWith(swapped);
  await call(swapped, { action: 'ask', method: 'partner' });
  const { id } = swapped.tree.guardian.me.request;
  swapped.tree.partnerships.me.partnerUid = 'second-account';
  swapped.tree.notifications.me = { n: reply(id, { fromUid: 'second-account' }) };
  await assert.rejects(call(swapped, { action: 'release' }), /not released/);
});

test('asking the partner needs a partner, and cancelling withdraws the request', async () => {
  const alone = fakeDatabase();
  await lockedWith(alone);
  await assert.rejects(call(alone, { action: 'ask', method: 'partner' }), /partner/);
  const db = partnered();
  await lockedWith(db);
  await call(db, { action: 'ask', method: 'partner' });
  const { id } = db.tree.guardian.me.request;
  await assert.rejects(call(db, { action: 'ask', method: 'delay' }), /already waiting/);
  assert.equal((await call(db, { action: 'cancel' })).request, null);
  assert.equal(db.tree.notifications.pat[id], undefined);
});

test('after a release the delay may be chosen again and the record may be closed', async () => {
  const db = fakeDatabase();
  await lockedWith(db, HOUR);
  assert.equal(await holds(db, 'me'), true);
  await call(db, { action: 'ask', method: 'delay' });
  await call(db, { action: 'release' }, HOUR);
  assert.equal(await holds(db, 'me'), false);
  await lockedWith(db, 1000, NEWER, HOUR);
  assert.equal(db.tree.guardian.me.delayMs, 1000);
  await call(db, { action: 'ask', method: 'delay' }, HOUR);
  await call(db, { action: 'close' }, HOUR + 1000);
  assert.equal(await holds(db, 'me'), false);
});

test('an account waiting to be deleted cannot be locked', async () => {
  const db = fakeDatabase({ deletions: { me: { deleteAt: 1 } } });
  await assert.rejects(call(db, { action: 'stage', password: PASSWORD }), /scheduled for deletion/);
});

test('unfinished attempts are limited and weak input is refused', async () => {
  const db = fakeDatabase();
  for (let count = 0; count < MAX_PENDING; count += 1) await call(db, { action: 'stage', password: PASSWORD });
  await assert.rejects(call(db, { action: 'stage', password: PASSWORD }), /Too many/);
  await assert.rejects(call(fakeDatabase(), { action: 'stage', password: 'short' }), /cannot be stored/);
  const other = fakeDatabase();
  const { id } = await call(other, { action: 'stage', password: PASSWORD });
  for (const delayMs of [-1, 1.5, '0', undefined]) {
    await assert.rejects(call(other, { action: 'promote', id, delayMs }), /delay/);
  }
});
