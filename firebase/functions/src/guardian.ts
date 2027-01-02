import crypto from 'node:crypto';
import { Auth, Database, MAX_DELAY_MS, partnerApproved, partnerOf, partnerRequest, refuse, requireGoogle } from './shared';
import { recordedDelay } from './release';

export const SETTING_ID = 'guardianRelease';
export const MAX_PENDING = 5;
const MAX_PASSWORD = 128;

interface Sealed {
  sealed: string;
  at: number;
}

interface Request {
  id: string;
  method: 'delay' | 'partner';
  startedAt?: number;
  endsAt?: number;
  partner?: string;
}

interface GuardianRecord {
  active?: Sealed;
  previous?: Sealed;
  pending?: Record<string, Sealed>;
  delayMs?: number;
  request?: Request;
  released?: boolean;
}

interface Context {
  db: Database;
  secret: Buffer;
  uid: string;
  email: string;
  now: number;
}

export function seal(secret: Buffer, uid: string, password: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', secret, iv);
  cipher.setAAD(Buffer.from(uid));
  const body = Buffer.concat([cipher.update(password, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
}

export function open(secret: Buffer, uid: string, sealed: string): string {
  const bytes = Buffer.from(sealed, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', secret, bytes.subarray(0, 12));
  decipher.setAAD(Buffer.from(uid));
  decipher.setAuthTag(bytes.subarray(12, 28));
  return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8');
}

function keyFrom(text: string): Buffer {
  const key = Buffer.from(String(text || '').trim(), 'base64');
  if (key.length !== 32) refuse('failed-precondition', 'The server key is not set up');
  return key;
}

async function recordOf(db: Database, uid: string): Promise<GuardianRecord> {
  return (await db.get(`guardian/${uid}`)) || {};
}

function delayFrom(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > MAX_DELAY_MS) {
    refuse('invalid-argument', 'That delay is not allowed');
  }
  return value;
}

async function stage({ db, secret, uid, now }: Context, { password }: any) {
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

async function promote({ db, uid, now }: Context, { id, delayMs }: any) {
  const delay = delayFrom(delayMs);
  const record = await recordOf(db, uid);
  const staged = record.pending && typeof id === 'string' ? record.pending[id] : null;
  if (!staged) refuse('not-found', 'There is no password waiting to be confirmed');
  const kept = record.released ? delay : Math.max(delay, record.delayMs || 0);
  await db.update({
    [`guardian/${uid}/previous`]: record.active || null,
    [`guardian/${uid}/active`]: { sealed: staged.sealed, at: now },
    [`guardian/${uid}/delayMs`]: kept,
    [`guardian/${uid}/pending`]: null,
    [`guardian/${uid}/request`]: null,
    [`guardian/${uid}/released`]: null,
  });
  return { locked: true };
}

async function ready(db: Database, uid: string, request: Request | undefined, now: number): Promise<boolean> {
  if (!request) return false;
  if (request.method === 'delay') return now >= (request.endsAt as number);
  return partnerApproved(db, uid, request.id, SETTING_ID);
}

async function delayFor(db: Database, uid: string, record: GuardianRecord, now: number): Promise<number> {
  return (await recordedDelay(db, uid, now)) ?? record.delayMs ?? 0;
}

async function status({ db, uid, now }: Context) {
  const record = await recordOf(db, uid);
  const request = record.request;
  return {
    locked: Boolean(record.active),
    delayMs: await delayFor(db, uid, record, now),
    hasPartner: Boolean(await partnerOf(db, uid)),
    request: request
      ? {
          method: request.method,
          totalMs: request.method === 'delay' && request.startedAt !== undefined ? (request.endsAt as number) - request.startedAt : null,
          remainingMs: request.method === 'delay' ? Math.max((request.endsAt as number) - now, 0) : null,
          ready: await ready(db, uid, request, now),
        }
      : null,
  };
}

async function ask(context: Context, { method }: any) {
  const { db, uid, email, now } = context;
  const record = await recordOf(db, uid);
  if (!record.active && !record.pending) refuse('not-found', 'Uninstall protection is not on');
  if (record.request) refuse('already-exists', 'A request is already waiting. Cancel it first');
  const id = crypto.randomBytes(12).toString('hex');
  if (method === 'delay') {
    const endsAt = now + (await delayFor(db, uid, record, now));
    await db.update({ [`guardian/${uid}/request`]: { id, method, startedAt: now, endsAt } });
  } else if (method === 'partner') {
    const partner = await partnerOf(db, uid);
    if (!partner) refuse('failed-precondition', 'You do not have an accountability partner');
    await db.update({
      [`guardian/${uid}/request`]: { id, method, partner },
      [`notifications/${partner}/${id}`]: partnerRequest(uid, email, SETTING_ID, now),
    });
  } else {
    refuse('invalid-argument', 'Choose the time delay or your accountability partner');
  }
  return status(context);
}

async function cancel(context: Context) {
  const { db, uid } = context;
  const { request } = await recordOf(db, uid);
  const changes: Record<string, unknown> = { [`guardian/${uid}/request`]: null };
  if (request?.partner) changes[`notifications/${request.partner}/${request.id}`] = null;
  await db.update(changes);
  return status(context);
}

async function release({ db, secret, uid, now }: Context) {
  const record = await recordOf(db, uid);
  if (!(await ready(db, uid, record.request, now))) refuse('permission-denied', 'The password is not released yet');
  const entries = [record.active, record.previous, ...Object.values(record.pending || {})].filter(
    (entry): entry is Sealed => Boolean(entry),
  );
  await db.update({ [`guardian/${uid}/released`]: true });
  return { passwords: entries.map(entry => open(secret, uid, entry.sealed)) };
}

async function close({ db, uid, now }: Context) {
  const record = await recordOf(db, uid);
  if (!(await ready(db, uid, record.request, now))) refuse('permission-denied', 'The password is not released yet');
  await db.update({ [`guardian/${uid}`]: null });
  return { locked: false };
}

const ACTIONS: Record<string, (context: Context, data: any) => Promise<any>> = {
  stage,
  promote,
  status,
  ask,
  cancel,
  release,
  close,
};

export async function handle(
  { db, secretText, auth, now }: { db: Database; secretText: string; auth: Auth | null | undefined; now: number },
  data: any,
): Promise<any> {
  requireGoogle(auth, 'Uninstall protection needs a Google sign-in');
  const name = data?.action;
  if (!Object.hasOwn(ACTIONS, name)) refuse('invalid-argument', 'Unknown action');
  const context = { db, secret: keyFrom(secretText), uid: auth.uid, email: auth.token.email || '', now };
  return ACTIONS[name](context, data);
}

export async function holds(db: Database, uid: string): Promise<boolean> {
  const record = await recordOf(db, uid);
  return Boolean(record.active || record.pending) && !record.released;
}
