const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const HOST = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
const NAMESPACE = `${process.env.GCLOUD_PROJECT}-default-rtdb`;

const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const tokenFor = uid => `${part({ alg: 'none', typ: 'JWT' })}.${part({ sub: uid, user_id: uid, iat: 0, exp: 4102444800 })}.`;

async function send(method, path, uid, body) {
  const owner = uid === 'owner';
  const reply = await fetch(`http://${HOST}/${path}.json?ns=${NAMESPACE}${owner ? '' : `&auth=${tokenFor(uid)}`}`, {
    method,
    headers: owner ? { Authorization: 'Bearer owner' } : {},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return reply.status;
}

const device = id => ({ device: { id, name: 'PC', lastSeenAt: 1 } });

test.before(async () => {
  const rules = fs.readFileSync(path.join(__dirname, 'database.rules.json'), 'utf8');
  const reply = await fetch(`http://${HOST}/.settings/rules.json?ns=${NAMESPACE}`, {
    method: 'PUT',
    headers: { Authorization: 'Bearer owner' },
    body: rules,
  });
  assert.equal(reply.status, 200);
});

test('a second PC cannot take an account that is held', async () => {
  assert.equal(await send('PATCH', 'users/u1', 'u1', device('first')), 200);
  assert.equal(await send('PATCH', 'users/u1', 'u1', { 'device/lastSeenAt': 2 }), 200);
  assert.equal(await send('PATCH', 'users/u1', 'u1', device('first')), 200);
  assert.equal(await send('PATCH', 'users/u1', 'u1', device('second')), 401);
  assert.equal(await send('PUT', 'users/u1/device/id', 'u1', 'second'), 401);
});

test('logging out frees it for the next PC', async () => {
  assert.equal(await send('PATCH', 'users/u1', 'u1', { device: null }), 200);
  assert.equal(await send('PATCH', 'users/u1', 'u1', device('second')), 200);
});

test('nobody reaches another account', async () => {
  assert.equal(await send('GET', 'users/u1', 'u2'), 401);
  assert.equal(await send('PATCH', 'users/u1', 'u2', { device: null }), 401);
});

test('server-only records are closed to their own user', async () => {
  for (const path of ['guardian/u1', 'moves/u1', 'delays/u1']) {
    assert.equal(await send('PUT', path, 'owner', { ms: 1 }), 200);
    assert.equal(await send('GET', path, 'u1'), 401, path);
    assert.equal(await send('PUT', path, 'u1', { ms: 0 }), 401, path);
    assert.equal(await send('DELETE', path, 'u1'), 401, path);
  }
});

test('only a partner can queue and cancel changes, and the mentee can clear them', async () => {
  const edit = fromUid => ({ fromUid, edits: '[]', at: 1 });
  assert.equal(await send('PUT', 'partnerships/m1', 'owner', { partnerUid: 'p1', partnerEmail: 'p@example.com' }), 200);
  assert.equal(await send('PUT', 'edits/m1/e1', 'stranger', edit('stranger')), 401);
  assert.equal(await send('PUT', 'edits/m1/e1', 'p1', edit('someone')), 401);
  assert.equal(await send('PUT', 'edits/m1/e1', 'p1', edit('p1')), 200);
  assert.equal(await send('GET', 'edits/m1', 'stranger'), 401);
  assert.equal(await send('DELETE', 'edits/m1/e1', 'stranger'), 401);
  assert.equal(await send('GET', 'edits/m1', 'p1'), 200);
  assert.equal(await send('PUT', 'edits/m1/e1', 'p1', edit('p1')), 401);
  assert.equal(await send('DELETE', 'edits/m1/e1', 'p1'), 200);
  assert.equal(await send('PUT', 'edits/m1/e1', 'p1', edit('p1')), 200);
  assert.equal(await send('GET', 'edits/m1', 'm1'), 200);
  assert.equal(await send('PATCH', 'edits/m1', 'm1', { e1: null }), 200);
});
