import type { Database } from './shared';

export interface Accounts {
  deleteUser(uid: string): Promise<void>;
}

export const DAY_MS = 24 * 60 * 60 * 1000;
export const GRACE_DAYS = 15;
const PARTNER_LEFT = 'partner_left';

export function legacyKey(email: string): string {
  return email.trim().toLowerCase().replaceAll('.', ',');
}

export function canonicalKey(email: string): string {
  const clean = email.trim().toLowerCase();
  const at = clean.indexOf('@');
  if (at < 1) return legacyKey(clean);
  const local = clean.slice(0, at);
  const domain = clean.slice(at + 1);
  if (domain !== 'gmail.com' && domain !== 'googlemail.com') return legacyKey(clean);
  const name = local.split('+')[0].replaceAll('.', '');
  return name ? `${name}@gmailcom` : legacyKey(clean);
}

export function scheduleFor(now: number) {
  return { requestedAt: now, deleteAt: now + GRACE_DAYS * DAY_MS };
}

export async function markForDeletion(db: Database, uid: string, email: string, now: number) {
  const existing = await db.get(`deletions/${uid}`);
  if (existing && existing.deleteAt) return existing;
  const entry = { ...scheduleFor(now), email: email || '' };
  await db.update({ [`deletions/${uid}`]: entry });
  return entry;
}

function notice(uid: string, email: string, now: number) {
  return { fromUid: uid, fromEmail: email || '', action: PARTNER_LEFT, isRequest: false, at: now };
}

export async function erase(db: Database, auth: Accounts, uid: string, now: number): Promise<void> {
  const profile = await db.get(`users/${uid}/profile`);
  const email: string = profile && profile.email ? profile.email : '';
  const changes: Record<string, unknown> = {};

  if (email) {
    for (const key of new Set([legacyKey(email), canonicalKey(email)])) {
      if ((await db.get(`emails/${key}`)) === uid) changes[`emails/${key}`] = null;
    }
  }

  const partnership = await db.get(`partnerships/${uid}`);
  if (partnership && partnership.partnerUid) {
    changes[`mentees/${partnership.partnerUid}/${uid}`] = null;
    changes[`notifications/${partnership.partnerUid}/left-${uid}`] = notice(uid, email, now);
  }
  changes[`partnerships/${uid}`] = null;

  const mentees = (await db.get(`mentees/${uid}`)) || {};
  for (const menteeUid of Object.keys(mentees)) {
    const theirs = await db.get(`partnerships/${menteeUid}`);
    if (theirs && theirs.partnerUid === uid) {
      changes[`partnerships/${menteeUid}`] = null;
      changes[`notifications/${menteeUid}/left-${uid}`] = notice(uid, email, now);
    }
  }
  changes[`mentees/${uid}`] = null;

  const invites: Record<string, Record<string, unknown>> = (await db.get('invites')) || {};
  changes[`invites/${uid}`] = null;
  for (const [menteeUid, partners] of Object.entries(invites)) {
    if (partners && partners[uid]) changes[`invites/${menteeUid}/${uid}`] = null;
  }

  changes[`shared/${uid}`] = null;
  changes[`edits/${uid}`] = null;
  changes[`notifications/${uid}`] = null;
  changes[`users/${uid}`] = null;
  changes[`overrideCodes/${uid}`] = null;
  changes[`serviceCodes/${uid}`] = null;
  changes[`guardian/${uid}`] = null;
  changes[`moves/${uid}`] = null;
  changes[`delays/${uid}`] = null;
  await db.update(changes);

  try {
    await auth.deleteUser(uid);
  } catch (error: any) {
    if (!error || error.code !== 'auth/user-not-found') throw error;
  }
  await db.update({ [`deletions/${uid}`]: null });
}

export async function eraseDue(db: Database, auth: Accounts, now: number) {
  const pending: Record<string, any> = (await db.get('deletions')) || {};
  const done: string[] = [];
  const failed: { uid: string; message: string }[] = [];
  for (const [uid, entry] of Object.entries(pending)) {
    if (!entry || typeof entry.deleteAt !== 'number' || entry.deleteAt > now) continue;
    try {
      await erase(db, auth, uid, now);
      done.push(uid);
    } catch (error: any) {
      failed.push({ uid, message: String(error && error.message) });
    }
  }
  return { done, failed };
}
