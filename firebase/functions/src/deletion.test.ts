import test from 'node:test';
import assert from 'node:assert/strict';
import { DAY_MS, canonicalKey, legacyKey, markForDeletion, erase, eraseDue } from './deletion';

function fakeDatabase(initial: object) {
  const tree = JSON.parse(JSON.stringify(initial));
  const walk = (path: string, create: boolean): any[] => {
    const parts = path.split('/').filter(Boolean);
    let node = tree;
    for (const part of parts.slice(0, -1)) {
      if (node[part] === undefined || node[part] === null) {
        if (!create) return [undefined, undefined];
        node[part] = {};
      }
      node = node[part];
    }
    return [node, parts[parts.length - 1]];
  };
  return {
    tree,
    async get(path: string) {
      if (!path) return tree;
      const [node, key] = walk(path, false);
      return node === undefined ? null : node[key] ?? null;
    },
    async update(changes: Record<string, unknown>) {
      for (const [path, value] of Object.entries(changes)) {
        const [node, key] = walk(path, value !== null);
        if (node === undefined) continue;
        if (value === null) delete node[key];
        else node[key] = value;
      }
    },
  };
}

const fakeAuth = (missing: string[] = []) => {
  const removed: string[] = [];
  return {
    removed,
    async deleteUser(uid: string) {
      if (missing.includes(uid)) throw Object.assign(new Error('gone'), { code: 'auth/user-not-found' });
      removed.push(uid);
    },
  };
};

const world = () => ({
  users: { ann: { profile: { email: 'Ann.Lee+x@gmail.com' } }, bob: { profile: { email: 'bob@example.com' } }, cy: { profile: { email: 'cy@example.com' } } },
  emails: { 'ann,lee+x@gmail,com': 'ann', 'annlee@gmailcom': 'ann', 'bob@example,com': 'bob', 'cy@example,com': 'cy' },
  partnerships: { ann: { partnerUid: 'bob' }, cy: { partnerUid: 'ann' } },
  mentees: { bob: { ann: 'ann@x' }, ann: { cy: 'cy@x' } },
  invites: { dee: { ann: true, bob: true } },
  shared: { ann: { settings: {} } },
  notifications: { ann: { n1: { action: 'change' } } },
  overrideCodes: { ann: '12345678' },
  serviceCodes: { ann: '87654321' },
  deletions: {},
});

test('canonical and legacy email keys match the app', () => {
  assert.equal(canonicalKey('Ann.Lee+x@gmail.com'), 'annlee@gmailcom');
  assert.equal(canonicalKey('ann.lee@googlemail.com'), 'annlee@gmailcom');
  assert.equal(canonicalKey('bob.k@example.com'), 'bob,k@example,com');
  assert.equal(legacyKey('Ann.Lee+x@gmail.com'), 'ann,lee+x@gmail,com');
});

test('marking sets a deletion date exactly 15 days out', async () => {
  const db = fakeDatabase(world());
  const entry = await markForDeletion(db, 'ann', 'ann@x', 1000);
  assert.equal(entry.requestedAt, 1000);
  assert.equal(entry.deleteAt, 1000 + 15 * DAY_MS);
  assert.deepEqual(db.tree.deletions.ann, { requestedAt: 1000, deleteAt: 1000 + 15 * DAY_MS, email: 'ann@x' });
});

test('marking twice keeps the first date', async () => {
  const db = fakeDatabase(world());
  await markForDeletion(db, 'ann', 'ann@x', 1000);
  const again = await markForDeletion(db, 'ann', 'ann@x', 9999);
  assert.equal(again.deleteAt, 1000 + 15 * DAY_MS);
});

test('an account not yet due is left alone', async () => {
  const db = fakeDatabase(world());
  const auth = fakeAuth();
  await markForDeletion(db, 'ann', 'ann@x', 1000);
  const outcome = await eraseDue(db, auth, 1000 + 15 * DAY_MS - 1);
  assert.deepEqual(outcome.done, []);
  assert.ok(db.tree.users.ann);
  assert.deepEqual(auth.removed, []);
});

test('a due account loses its data, email index, links and sign-in', async () => {
  const db = fakeDatabase(world());
  const auth = fakeAuth();
  await markForDeletion(db, 'ann', 'ann@x', 1000);
  const outcome = await eraseDue(db, auth, 1000 + 15 * DAY_MS);
  assert.deepEqual(outcome.done, ['ann']);
  assert.equal(db.tree.users.ann, undefined);
  assert.equal(db.tree.shared.ann, undefined);
  assert.equal(db.tree.notifications.ann, undefined);
  assert.equal(db.tree.overrideCodes.ann, undefined);
  assert.equal(db.tree.serviceCodes.ann, undefined);
  assert.equal(db.tree.emails['ann,lee+x@gmail,com'], undefined);
  assert.equal(db.tree.emails['annlee@gmailcom'], undefined);
  assert.equal(db.tree.deletions.ann, undefined);
  assert.deepEqual(auth.removed, ['ann']);
});

test('other people keep their data and email entries', async () => {
  const db = fakeDatabase(world());
  await erase(db, fakeAuth(), 'ann', 5);
  assert.ok(db.tree.users.bob);
  assert.equal(db.tree.emails['bob@example,com'], 'bob');
  assert.equal(db.tree.emails['cy@example,com'], 'cy');
});

test('partner links are cleaned on both sides and the other person is told', async () => {
  const db = fakeDatabase(world());
  await erase(db, fakeAuth(), 'ann', 5);
  assert.equal(db.tree.partnerships.ann, undefined);
  assert.equal(db.tree.mentees.bob.ann, undefined);
  assert.equal(db.tree.notifications.bob['left-ann'].action, 'partner_left');
  assert.equal(db.tree.partnerships.cy, undefined);
  assert.equal(db.tree.mentees.ann, undefined);
  assert.equal(db.tree.notifications.cy['left-ann'].action, 'partner_left');
});

test('invites sent to or by the account are removed', async () => {
  const db = fakeDatabase(world());
  await erase(db, fakeAuth(), 'ann', 5);
  assert.equal(db.tree.invites.dee.ann, undefined);
  assert.equal(db.tree.invites.dee.bob, true);
});

test('an email entry that now belongs to someone else is not removed', async () => {
  const data = world();
  data.emails['annlee@gmailcom'] = 'someone-else';
  const db = fakeDatabase(data);
  await erase(db, fakeAuth(), 'ann', 5);
  assert.equal(db.tree.emails['annlee@gmailcom'], 'someone-else');
});

test('a sign-in that is already gone does not block the erase', async () => {
  const db = fakeDatabase(world());
  await markForDeletion(db, 'ann', 'ann@x', 1000);
  const outcome = await eraseDue(db, fakeAuth(['ann']), 1000 + 15 * DAY_MS);
  assert.deepEqual(outcome.done, ['ann']);
  assert.equal(db.tree.deletions.ann, undefined);
});

test('one failure does not stop the others and keeps the failed mark', async () => {
  const db = fakeDatabase(world());
  await markForDeletion(db, 'ann', 'ann@x', 1000);
  await markForDeletion(db, 'bob', 'bob@x', 1000);
  const auth = { async deleteUser(uid: string) { if (uid === 'ann') throw new Error('boom'); } };
  const outcome = await eraseDue(db, auth, 1000 + 15 * DAY_MS);
  assert.deepEqual(outcome.done, ['bob']);
  assert.equal(outcome.failed[0].uid, 'ann');
  assert.ok(db.tree.deletions.ann);
});
