import { Database, partnerOf } from './shared';

export const AWAY_AFTER_MS = 3 * 24 * 60 * 60 * 1000;
export const BACK_MARGIN_MS = 10 * 60 * 1000;
export const CHECK_SCHEDULE = 'every 24 hours';

interface Mark {
  since: number;
  partnerUid: string;
}

async function notice(db: Database, uid: string, partner: string, id: string, action: string, now: number) {
  const email: string = (await db.get(`users/${uid}/profile/email`)) || '';
  return { [`notifications/${partner}/${id}-${uid}`]: { fromUid: uid, fromEmail: email, action, isRequest: false, at: now } };
}

async function check(db: Database, uid: string, partner: string | undefined, mark: Mark | undefined, now: number) {
  const device = partner ? await db.get(`users/${uid}/device`) : null;
  if (!partner || !device) {
    if (mark) await db.update({ [`presence/${uid}`]: null });
    return null;
  }
  const seen: number = device.lastSeenAt;
  if (mark && mark.partnerUid === partner) {
    if (!(seen > mark.since + BACK_MARGIN_MS)) return null;
    await db.update({ ...(await notice(db, uid, partner, 'back', 'seen_again', now)), [`presence/${uid}`]: null });
    return 'back';
  }
  if (!(now - seen >= AWAY_AFTER_MS)) return null;
  await db.update({
    ...(await notice(db, uid, partner, 'away', 'not_seen', now)),
    [`presence/${uid}`]: { since: seen, partnerUid: partner },
  });
  return 'away';
}

export async function checkPresence(db: Database, now: number) {
  const partnerships: Record<string, { partnerUid?: string }> = (await db.get('partnerships')) || {};
  const marks: Record<string, Mark> = (await db.get('presence')) || {};
  const away: string[] = [];
  const back: string[] = [];
  const failed: { uid: string; message: string }[] = [];
  for (const uid of new Set([...Object.keys(partnerships), ...Object.keys(marks)])) {
    try {
      const outcome = await check(db, uid, partnerships[uid]?.partnerUid, marks[uid], now);
      if (outcome === 'away') away.push(uid);
      if (outcome === 'back') back.push(uid);
    } catch (error: any) {
      failed.push({ uid, message: String(error && error.message) });
    }
  }
  return { away, back, failed };
}

export async function reportRemoval(db: Database, uid: string, removedAt: number, now: number) {
  const partner = await partnerOf(db, uid);
  if (!partner) return false;
  await db.update({
    ...(await notice(db, uid, partner, 'removed', 'app_removed', now)),
    [`presence/${uid}`]: { since: removedAt, partnerUid: partner },
  });
  return true;
}
