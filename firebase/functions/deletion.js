const DAY_MS = 24 * 60 * 60 * 1000;
const GRACE_DAYS = 15;
const PARTNER_LEFT = 'partner_left';

function legacyKey(email) {
  return email.trim().toLowerCase().replaceAll('.', ',');
}

function canonicalKey(email) {
  const clean = email.trim().toLowerCase();
  const at = clean.indexOf('@');
  if (at < 1) return legacyKey(clean);
  const local = clean.slice(0, at);
  const domain = clean.slice(at + 1);
  if (domain !== 'gmail.com' && domain !== 'googlemail.com') return legacyKey(clean);
  const name = local.split('+')[0].replaceAll('.', '');
  return name ? `${name}@gmailcom` : legacyKey(clean);
}

function scheduleFor(now) {
  return { requestedAt: now, deleteAt: now + GRACE_DAYS * DAY_MS };
}

async function markForDeletion(db, uid, email, now) {
  const existing = await db.get(`deletions/${uid}`);
  if (existing && existing.deleteAt) return existing;
  const entry = { ...scheduleFor(now), email: email || '' };
  await db.update({ [`deletions/${uid}`]: entry });
  return entry;
}

function notice(uid, email, now) {
  return { fromUid: uid, fromEmail: email || '', action: PARTNER_LEFT, isRequest: false, at: now };
}

async function erase(db, auth, uid, now) {
  const profile = await db.get(`users/${uid}/profile`);
  const email = profile && profile.email ? profile.email : '';
  const changes = {};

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

  const invites = (await db.get('invites')) || {};
  changes[`invites/${uid}`] = null;
  for (const [menteeUid, partners] of Object.entries(invites)) {
    if (partners && partners[uid]) changes[`invites/${menteeUid}/${uid}`] = null;
  }

  changes[`shared/${uid}`] = null;
  changes[`notifications/${uid}`] = null;
  changes[`users/${uid}`] = null;
  changes[`overrideCodes/${uid}`] = null;
  await db.update(changes);

  try {
    await auth.deleteUser(uid);
  } catch (error) {
    if (!error || error.code !== 'auth/user-not-found') throw error;
  }
  await db.update({ [`deletions/${uid}`]: null });
}

async function eraseDue(db, auth, now) {
  const pending = (await db.get('deletions')) || {};
  const done = [];
  const failed = [];
  for (const [uid, entry] of Object.entries(pending)) {
    if (!entry || typeof entry.deleteAt !== 'number' || entry.deleteAt > now) continue;
    try {
      await erase(db, auth, uid, now);
      done.push(uid);
    } catch (error) {
      failed.push({ uid, message: String(error && error.message) });
    }
  }
  return { done, failed };
}

module.exports = { DAY_MS, GRACE_DAYS, legacyKey, canonicalKey, scheduleFor, markForDeletion, erase, eraseDue };
