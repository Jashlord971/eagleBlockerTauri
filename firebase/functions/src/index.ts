import { onCall, HttpsError } from 'firebase-functions/v2/https';
import { onSchedule } from 'firebase-functions/v2/scheduler';
import { onValueWritten } from 'firebase-functions/v2/database';
import { CHECK_SCHEDULE, checkPresence, reportRemoval } from './presence';
import { defineSecret } from 'firebase-functions/params';
import * as admin from 'firebase-admin';
import { markForDeletion, eraseDue } from './deletion';
import { handle, holds } from './guardian';
import * as release from './release';
import { CallError, Database } from './shared';

const guardianKey = defineSecret('GUARDIAN_KEY');

admin.initializeApp({ databaseURL: 'https://eagleblocker-for-pc-default-rtdb.firebaseio.com' });

const database: Database = {
  async get(path) {
    return (await admin.database().ref(path).get()).val();
  },
  async update(changes) {
    await admin.database().ref().update(changes);
  },
};

async function answer<T>(name: string, work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error: any) {
    if (error instanceof CallError) throw new HttpsError(error.code, error.message);
    console.error(`${name} failed: ${error && error.message}`);
    throw new HttpsError('internal', 'That could not be done. Try again');
  }
}

export const requestAccountDeletion = onCall({ region: 'us-central1' }, async request => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first');
  const email = request.auth.token.email || '';
  if (await holds(database, request.auth.uid)) {
    throw new HttpsError('failed-precondition', 'Turn off uninstall protection before deleting your account');
  }
  const entry = await markForDeletion(database, request.auth.uid, email, Date.now());
  return { requestedAt: entry.requestedAt, deleteAt: entry.deleteAt };
});

export const guardian = onCall({ region: 'us-central1', secrets: [guardianKey] }, request =>
  answer('guardian', () =>
    handle({ db: database, secretText: guardianKey.value(), auth: request.auth, now: Date.now() }, request.data),
  ),
);

export const accountRelease = onCall({ region: 'us-central1' }, request =>
  answer('account release', () =>
    release.handle({ db: database, auth: request.auth, now: Date.now() }, request.data),
  ),
);

export const watchPresence = onSchedule({ region: 'us-central1', schedule: CHECK_SCHEDULE }, async () => {
  const outcome = await checkPresence(database, Date.now());
  console.log(`not seen: ${outcome.away.length}, seen again: ${outcome.back.length}, failed: ${outcome.failed.length}`);
  for (const failure of outcome.failed) console.error(`presence check failed for ${failure.uid}: ${failure.message}`);
});

export const appRemoved = onValueWritten(
  { ref: '/users/{uid}/device/removedAt', region: 'us-central1', instance: 'eagleblocker-for-pc-default-rtdb' },
  async event => {
    const removedAt = event.data.after.val();
    if (typeof removedAt === 'number') await reportRemoval(database, event.params.uid, removedAt, Date.now());
  },
);

export const eraseDeletedAccounts =onSchedule({ region: 'us-central1', schedule: 'every 24 hours' }, async () => {
  const outcome = await eraseDue(database, admin.auth(), Date.now());
  console.log(`accounts erased: ${outcome.done.length}, failed: ${outcome.failed.length}`);
  for (const failure of outcome.failed) console.error(`erase failed for ${failure.uid}: ${failure.message}`);
});
