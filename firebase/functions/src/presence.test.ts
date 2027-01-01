import test from 'node:test';
import assert from 'node:assert/strict';
import { AWAY_AFTER_MS, CHECK_SCHEDULE, checkPresence, reportRemoval } from './presence';

test('quiet computers are looked for once a day', () => {
  assert.equal(CHECK_SCHEDULE, 'every 24 hours');
});

const NOW = 10 * AWAY_AFTER_MS;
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

const partnered = (lastSeenAt: number) =>
  fakeDatabase({
    partnerships: { me: { partnerUid: 'pat' } },
    users: { me: { profile: { email: 'me@example.com' }, device: { id: 'pc', lastSeenAt } } },
  });

const inbox = (db: ReturnType<typeof fakeDatabase>) => Object.keys(db.tree.notifications?.pat ?? {});

test('the partner is told once when the PC has not been seen for long enough', async () => {
  const db = partnered(NOW - AWAY_AFTER_MS);

  assert.deepEqual((await checkPresence(db, NOW)).away, ['me']);
  assert.deepEqual((await checkPresence(db, NOW + HOUR)).away, []);

  assert.deepEqual(db.tree.notifications.pat['away-me'], {
    fromUid: 'me',
    fromEmail: 'me@example.com',
    action: 'not_seen',
    isRequest: false,
    at: NOW,
  });
});

test('a PC seen recently raises nothing', async () => {
  const db = partnered(NOW - AWAY_AFTER_MS + 1);

  await checkPresence(db, NOW);

  assert.deepEqual(inbox(db), []);
});

test('the partner is told when the PC comes back', async () => {
  const db = partnered(NOW - AWAY_AFTER_MS);
  await checkPresence(db, NOW);
  db.tree.users.me.device.lastSeenAt = NOW + HOUR;

  assert.deepEqual((await checkPresence(db, NOW + HOUR)).back, ['me']);

  assert.equal(db.tree.notifications.pat['back-me'].action, 'seen_again');
  assert.equal(db.tree.presence.me, undefined);
});

test('logging out raises nothing and forgets the alert', async () => {
  const db = partnered(NOW - AWAY_AFTER_MS);
  await checkPresence(db, NOW);
  delete db.tree.users.me.device;
  delete db.tree.notifications;

  await checkPresence(db, NOW + HOUR);

  assert.deepEqual(inbox(db), []);
  assert.equal(db.tree.presence.me, undefined);
});

test('without a partner nothing is sent', async () => {
  const db = partnered(0);
  delete db.tree.partnerships.me;

  await checkPresence(db, NOW);
  assert.equal(await reportRemoval(db, 'me', NOW, NOW), false);

  assert.equal(db.tree.notifications, undefined);
});

test('an uninstall is told at once and is not repeated as not seen', async () => {
  const db = partnered(NOW - 1000);

  assert.equal(await reportRemoval(db, 'me', NOW, NOW), true);
  db.tree.users.me.device.lastSeenAt = NOW + 30_000;
  await checkPresence(db, NOW + 2 * AWAY_AFTER_MS);

  assert.deepEqual(inbox(db), ['removed-me']);
});

test('a PC that keeps reporting after an uninstall is told as seen again', async () => {
  const db = partnered(NOW);
  await reportRemoval(db, 'me', NOW, NOW);
  db.tree.users.me.device.lastSeenAt = NOW + HOUR;

  await checkPresence(db, NOW + HOUR);

  assert.deepEqual(inbox(db), ['removed-me', 'back-me']);
});
