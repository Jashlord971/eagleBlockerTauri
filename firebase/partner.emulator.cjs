const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const guardian = require('./functions/lib/guardian');

const HOST = process.env.FIREBASE_DATABASE_EMULATOR_HOST;
const NAMESPACE = `${process.env.GCLOUD_PROJECT}-default-rtdb`;
const SERVER = 'server';
const SECRET = crypto.randomBytes(32).toString('base64');
const PASSWORD = 'Emulator-Only-Password-1';
const HOUR = 60 * 60 * 1000;

const owner = { uid: 'owner1', email: 'owner@example.com' };
const partner = { uid: 'partner1', email: 'partner@example.com' };
const stranger = { uid: 'stranger1', email: 'stranger@example.com' };

const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const tokenFor = ({ uid, email }) =>
  `${part({ alg: 'none', typ: 'JWT' })}.${part({ sub: uid, user_id: uid, email, email_verified: true, iat: 0, exp: 4102444800 })}.`;

async function send(method, at, who, body) {
  const server = who === SERVER;
  const reply = await fetch(`http://${HOST}/${at}.json?ns=${NAMESPACE}${server ? '' : `&auth=${tokenFor(who)}`}`, {
    method,
    headers: server ? { Authorization: 'Bearer owner' } : {},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: reply.status, body: await reply.json() };
}

const db = {
  get: async at => (await send('GET', at, SERVER)).body,
  update: async changes => assert.equal((await send('PATCH', '', SERVER, changes)).status, 200),
};

const call = (data, now = Date.now()) =>
  guardian.handle(
    { db, secretText: SECRET, now, auth: { uid: owner.uid, token: { email: owner.email, firebase: { sign_in_provider: 'google.com' } } } },
    data,
  );

const note = (from, action, isRequest, extra = {}) => ({
  fromUid: from.uid,
  fromEmail: from.email,
  action,
  isRequest,
  at: { '.sv': 'timestamp' },
  ...extra,
});

const approval = (from, requestId, response) =>
  note(from, 'change', false, { response, requestId, settingId: guardian.SETTING_ID, target: 0 });

async function askPartner() {
  await call({ action: 'ask', method: 'partner' });
  return (await db.get(`guardian/${owner.uid}/request`)).id;
}

const answer = (id, response) =>
  send('PATCH', '', partner, {
    [`notifications/${owner.uid}/reply-${id}`]: approval(partner, id, response),
    [`notifications/${partner.uid}/${id}/handled`]: true,
  });

const refused = /not released yet/;

test.before(async () => {
  const rules = fs.readFileSync(path.join(__dirname, 'database.rules.json'), 'utf8');
  const reply = await fetch(`http://${HOST}/.settings/rules.json?ns=${NAMESPACE}`, {
    method: 'PUT',
    headers: { Authorization: 'Bearer owner' },
    body: rules,
  });
  assert.equal(reply.status, 200);
  assert.equal((await send('PUT', '', SERVER, null)).status, 200);
});

test('protection is locked with a delay and no partner yet', async () => {
  const staged = await call({ action: 'stage', password: PASSWORD });
  await call({ action: 'promote', id: staged.id, delayMs: HOUR });
  const status = await call({ action: 'status' });
  assert.equal(status.locked, true);
  assert.equal(status.hasPartner, false);
  await assert.rejects(call({ action: 'ask', method: 'partner' }), /do not have an accountability partner/);
});

test('nobody can make themselves or anyone else the partner without an invite', async () => {
  const claim = { partnerUid: partner.uid, partnerEmail: partner.email };
  assert.equal((await send('PUT', `partnerships/${owner.uid}`, partner, claim)).status, 401);
  assert.equal((await send('PUT', `partnerships/${owner.uid}`, owner, claim)).status, 401);
});

test('a partner added after locking accepts the invite', async () => {
  const invited = await send('PATCH', '', owner, {
    [`invites/${owner.uid}/${partner.uid}`]: true,
    [`notifications/${partner.uid}/invite1`]: note(owner, 'add_partner', true),
  });
  assert.equal(invited.status, 200);
  const accepted = await send('PATCH', '', partner, {
    [`invites/${owner.uid}/${partner.uid}`]: null,
    [`partnerships/${owner.uid}`]: { partnerUid: partner.uid, partnerEmail: partner.email },
    [`mentees/${partner.uid}/${owner.uid}`]: owner.email,
    [`notifications/${owner.uid}/reply-invite1`]: note(partner, 'add_partner', false, { response: true, requestId: 'invite1' }),
  });
  assert.equal(accepted.status, 200);
  assert.equal((await call({ action: 'status' })).hasPartner, true);
});

test('asking reaches the partner and releases nothing by itself', async () => {
  const id = await askPartner();
  const asked = (await send('GET', `notifications/${partner.uid}/${id}`, partner)).body;
  assert.equal(asked.settingId, guardian.SETTING_ID);
  assert.equal(asked.isRequest, true);
  await assert.rejects(call({ action: 'release' }), refused);
});

test('neither the owner nor a stranger can fake the approval', async () => {
  const { id } = await db.get(`guardian/${owner.uid}/request`);
  const at = `notifications/${owner.uid}/forged`;
  assert.equal((await send('PUT', at, owner, approval(partner, id, true))).status, 401);
  assert.equal((await send('PUT', at, stranger, approval(partner, id, true))).status, 401);
  assert.equal((await send('PUT', at, stranger, approval(stranger, id, true))).status, 401);
  await assert.rejects(call({ action: 'release' }), refused);
});

test('a partner who declines keeps the password locked', async () => {
  const { id } = await db.get(`guardian/${owner.uid}/request`);
  assert.equal((await answer(id, false)).status, 200);
  await assert.rejects(call({ action: 'release' }), refused);
});

test('cancelling withdraws the request, and an old approval does not count for a new one', async () => {
  const old = (await db.get(`guardian/${owner.uid}/request`)).id;
  await call({ action: 'cancel' });
  assert.equal(await db.get(`notifications/${partner.uid}/${old}`), null);
  assert.equal((await answer(old, true)).status, 401);
  assert.equal((await send('PUT', `notifications/${owner.uid}/late`, partner, approval(partner, old, true))).status, 200);
  await askPartner();
  await assert.rejects(call({ action: 'release' }), refused);
});

test('approval releases the password without waiting for the delay', async () => {
  const { id } = await db.get(`guardian/${owner.uid}/request`);
  assert.equal((await answer(id, true)).status, 200);
  assert.equal((await call({ action: 'status' })).request.ready, true);
  assert.deepEqual(await call({ action: 'release' }), { passwords: [PASSWORD] });
  assert.deepEqual(await call({ action: 'close' }), { locked: false });
});
