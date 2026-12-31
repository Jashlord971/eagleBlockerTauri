import crypto from 'node:crypto';
import { Auth, Database, MAX_DELAY_MS, partnerApproved, partnerOf, partnerRequest, refuse, requireGoogle } from './shared';

export const SETTING_ID = 'accountRelease';
export const DEFAULT_DELAY_MS = 3 * 60 * 1000;

interface Move {
  id: string;
  method: 'delay' | 'partner';
  holder: string;
  deviceId: string;
  startedAt: number;
  endsAt?: number;
  partner?: string;
}

interface Context {
  db: Database;
  uid: string;
  email: string;
  deviceId: string;
  now: number;
}

async function delayOf(db: Database, uid: string): Promise<number> {
  const delay = await db.get(`users/${uid}/settings/delayTimeOutMs`);
  return Number.isInteger(delay) && delay >= 0 && delay <= MAX_DELAY_MS ? delay : DEFAULT_DELAY_MS;
}

async function situation({ db, uid, deviceId }: Context) {
  const holder: string | null = await db.get(`users/${uid}/device/id`);
  const held = Boolean(holder) && holder !== deviceId;
  const saved: Move | null = await db.get(`moves/${uid}`);
  const request = held && saved && saved.holder === holder && saved.deviceId === deviceId ? saved : null;
  return { holder, held, saved, request };
}

async function ready(db: Database, uid: string, request: Move | null, now: number): Promise<boolean> {
  if (!request) return false;
  if (request.method === 'delay') return now >= (request.endsAt as number);
  return partnerApproved(db, uid, request.id, SETTING_ID);
}

async function describe(context: Context) {
  const { db, uid, now } = context;
  const { held, request } = await situation(context);
  const timed = request?.method === 'delay';
  return {
    held,
    hasPartner: Boolean(await partnerOf(db, uid)),
    request: request
      ? {
          method: request.method,
          totalMs: timed ? (request.endsAt as number) - request.startedAt : null,
          remainingMs: timed ? Math.max((request.endsAt as number) - now, 0) : null,
          ready: await ready(db, uid, request, now),
        }
      : null,
  };
}

async function ask(context: Context, { method }: any) {
  const { db, uid, email, deviceId, now } = context;
  const { holder, held, request } = await situation(context);
  if (!held) refuse('failed-precondition', 'This account can already sign in here');
  if (request) refuse('already-exists', 'A request is already waiting. Cancel it first');
  const id = crypto.randomBytes(12).toString('hex');
  const entry = { id, method, holder, deviceId, startedAt: now };
  if (method === 'delay') {
    await db.update({ [`moves/${uid}`]: { ...entry, endsAt: now + (await delayOf(db, uid)) } });
  } else if (method === 'partner') {
    const partner = await partnerOf(db, uid);
    if (!partner) refuse('failed-precondition', 'You do not have an accountability partner');
    await db.update({
      [`moves/${uid}`]: { ...entry, partner },
      [`notifications/${partner}/${id}`]: partnerRequest(uid, email, SETTING_ID, now),
    });
  } else {
    refuse('invalid-argument', 'Choose the time delay or your accountability partner');
  }
  return describe(context);
}

async function cancel(context: Context) {
  const { db, uid } = context;
  const { saved } = await situation(context);
  const changes: Record<string, unknown> = { [`moves/${uid}`]: null };
  if (saved?.partner) changes[`notifications/${saved.partner}/${saved.id}`] = null;
  await db.update(changes);
  return describe(context);
}

async function claim(context: Context) {
  const { db, uid, now } = context;
  const { held, request } = await situation(context);
  if (!held) {
    await db.update({ [`moves/${uid}`]: null });
    return { freed: true };
  }
  if (!(await ready(db, uid, request, now))) return { freed: false };
  await db.update({ [`users/${uid}/device`]: null, [`moves/${uid}`]: null });
  return { freed: true };
}

const ACTIONS: Record<string, (context: Context, data: any) => Promise<any>> = { status: describe, ask, cancel, claim };

export async function handle(
  { db, auth, now }: { db: Database; auth: Auth | null | undefined; now: number },
  data: any,
): Promise<any> {
  requireGoogle(auth, 'This needs a Google sign-in');
  const name = data?.action;
  if (!Object.hasOwn(ACTIONS, name)) refuse('invalid-argument', 'Unknown action');
  const deviceId = data.deviceId;
  if (typeof deviceId !== 'string' || !deviceId || deviceId.length > 128) {
    refuse('invalid-argument', 'This PC could not be identified');
  }
  return ACTIONS[name]({ db, uid: auth.uid, email: auth.token.email || '', deviceId, now }, data);
}
