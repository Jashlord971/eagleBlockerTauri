const crypto = require('node:crypto');

const SETTING_ID = 'guardianRelease';
const MAX_PENDING = 5;
const MAX_PASSWORD = 128;
const MAX_DELAY_MS = 90 * 24 * 60 * 60 * 1000;

class GuardianError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const refuse = (code, message) => {
  throw new GuardianError(code, message);
};

function seal(secret, uid, password) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', secret, iv);
  cipher.setAAD(Buffer.from(uid));
  const body = Buffer.concat([cipher.update(password, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
}

function open(secret, uid, sealed) {
  const bytes = Buffer.from(sealed, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', secret, bytes.subarray(0, 12));
  decipher.setAAD(Buffer.from(uid));
  decipher.setAuthTag(bytes.subarray(12, 28));
  return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8');
}

function keyFrom(text) {
  const key = Buffer.from(String(text || '').trim(), 'base64');
  if (key.length !== 32) refuse('failed-precondition', 'The server key is not set up');
  return key;
}

function requireGoogle(auth) {
  if (!auth) refuse('unauthenticated', 'Sign in first');
  const provider = auth.token && auth.token.firebase && auth.token.firebase.sign_in_provider;
  if (provider !== 'google.com') refuse('permission-denied', 'Uninstall protection needs a Google sign-in');
}

async function recordOf(db, uid) {
  return (await db.get(`guardian/${uid}`)) || {};
}

async function partnerOf(db, uid) {
  const partnership = await db.get(`partnerships/${uid}`);
  return (partnership && partnership.partnerUid) || null;
}

function delayFrom(value) {
  if (!Number.isInteger(value) || value < 0 || value > MAX_DELAY_MS) refuse('invalid-argument', 'That delay is not allowed');
  return value;
}

async function stage({ db, secret, uid, now }, { password }) {
  if (typeof password !== 'string' || password.length < 16 || password.length > MAX_PASSWORD) {
    refuse('invalid-argument', 'That password cannot be stored');
  }
  if (await db.get(`deletions/${uid}`)) refuse('failed-precondition', 'This account is scheduled for deletion');
  const record = await recordOf(db, uid);
  const waiting = Object.keys(record.pending || {});
  if (waiting.length >= MAX_PENDING) refuse('resource-exhausted', 'Too many unfinished attempts. Contact support');
  const id = crypto.randomBytes(12).toString('hex');
  await db.update({ [`guardian/${uid}/pending/${id}`]: { sealed: seal(secret, uid, password), at: now } });
  return { id, uid };
}

async function promote({ db, uid, now }, { id, delayMs }) {
  const delay = delayFrom(delayMs);
  const record = await recordOf(db, uid);
  const staged = record.pending && typeof id === 'string' ? record.pending[id] : null;
  if (!staged) refuse('not-found', 'There is no password waiting to be confirmed');
  const kept = record.released ? delay : Math.max(delay, record.delayMs || 0);
  const fresh = record.released || !record.active;
  const partner = fresh ? await partnerOf(db, uid) : record.partner || null;
  await db.update({
    [`guardian/${uid}/partner`]: partner,
    [`guardian/${uid}/previous`]: record.active || null,
    [`guardian/${uid}/active`]: { sealed: staged.sealed, at: now },
    [`guardian/${uid}/delayMs`]: kept,
    [`guardian/${uid}/pending`]: null,
    [`guardian/${uid}/request`]: null,
    [`guardian/${uid}/released`]: null,
  });
  return { locked: true };
}

async function trustedPartner(db, uid, record) {
  const partner = await partnerOf(db, uid);
  return partner && partner === record.partner ? partner : null;
}

async function approval(db, uid, record) {
  const { request } = record;
  const partner = await trustedPartner(db, uid, record);
  if (!partner) return false;
  const inbox = (await db.get(`notifications/${uid}`)) || {};
  return Object.values(inbox).some(
    note =>
      note.fromUid === partner &&
      note.action === 'change' &&
      note.isRequest === false &&
      note.requestId === request.id &&
      note.settingId === SETTING_ID &&
      note.response === true,
  );
}

async function ready(db, uid, record, now) {
  const { request } = record;
  if (!request) return false;
  if (request.method === 'delay') return now >= request.endsAt;
  return approval(db, uid, record);
}

async function status({ db, uid, now }) {
  const record = await recordOf(db, uid);
  const request = record.request || null;
  return {
    locked: Boolean(record.active),
    delayMs: record.delayMs || 0,
    hasPartner: Boolean(await trustedPartner(db, uid, record)),
    request: request && {
      method: request.method,
      remainingMs: request.method === 'delay' ? Math.max(request.endsAt - now, 0) : null,
      ready: await ready(db, uid, record, now),
    },
  };
}

async function ask({ db, uid, email, now }, { method }) {
  const record = await recordOf(db, uid);
  if (!record.active && !record.pending) refuse('not-found', 'Uninstall protection is not on');
  if (record.request) refuse('already-exists', 'A request is already waiting. Cancel it first');
  const id = crypto.randomBytes(12).toString('hex');
  if (method === 'delay') {
    await db.update({ [`guardian/${uid}/request`]: { id, method, endsAt: now + (record.delayMs || 0) } });
  } else if (method === 'partner') {
    const partner = await trustedPartner(db, uid, record);
    if (!partner) refuse('failed-precondition', 'Only the accountability partner you had when you locked can approve this');
    await db.update({
      [`guardian/${uid}/request`]: { id, method, partner },
      [`notifications/${partner}/${id}`]: {
        fromUid: uid,
        fromEmail: email,
        action: 'change',
        isRequest: true,
        settingId: SETTING_ID,
        target: 0,
        at: now,
      },
    });
  } else {
    refuse('invalid-argument', 'Choose the time delay or your accountability partner');
  }
  return status({ db, uid, now });
}

async function cancel({ db, uid, now }) {
  const { request } = await recordOf(db, uid);
  const changes = { [`guardian/${uid}/request`]: null };
  if (request && request.partner) changes[`notifications/${request.partner}/${request.id}`] = null;
  await db.update(changes);
  return status({ db, uid, now });
}

async function release({ db, secret, uid, now }) {
  const record = await recordOf(db, uid);
  if (!(await ready(db, uid, record, now))) refuse('permission-denied', 'The password is not released yet');
  const entries = [record.active, record.previous, ...Object.values(record.pending || {})].filter(Boolean);
  await db.update({ [`guardian/${uid}/released`]: true });
  return { passwords: entries.map(entry => open(secret, uid, entry.sealed)) };
}

async function close({ db, uid, now }) {
  const record = await recordOf(db, uid);
  if (!(await ready(db, uid, record, now))) refuse('permission-denied', 'The password is not released yet');
  await db.update({ [`guardian/${uid}`]: null });
  return { locked: false };
}

const ACTIONS = { stage, promote, status, ask, cancel, release, close };

async function handle({ db, secretText, auth, now }, data) {
  requireGoogle(auth);
  const action = ACTIONS[data && data.action];
  if (!action || !Object.hasOwn(ACTIONS, data.action)) refuse('invalid-argument', 'Unknown action');
  const context = { db, secret: keyFrom(secretText), uid: auth.uid, email: auth.token.email || '', now };
  return action(context, data);
}

async function holds(db, uid) {
  const record = await recordOf(db, uid);
  return Boolean(record.active || record.pending) && !record.released;
}

module.exports = { SETTING_ID, MAX_PENDING, GuardianError, seal, open, handle, holds };
