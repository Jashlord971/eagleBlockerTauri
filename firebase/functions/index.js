const { onCall, HttpsError } = require('firebase-functions/v2/https');
const { onSchedule } = require('firebase-functions/v2/scheduler');
const admin = require('firebase-admin');
const { defineSecret } = require('firebase-functions/params');
const { markForDeletion, eraseDue } = require('./deletion');
const { GuardianError, handle, holds } = require('./guardian');

const guardianKey = defineSecret('GUARDIAN_KEY');

admin.initializeApp({ databaseURL: 'https://eagleblocker-for-pc-default-rtdb.firebaseio.com' });

const database = {
  async get(path) {
    return (await admin.database().ref(path).get()).val();
  },
  async update(changes) {
    await admin.database().ref().update(changes);
  },
};

exports.requestAccountDeletion = onCall({ region: 'us-central1' }, async request => {
  if (!request.auth) throw new HttpsError('unauthenticated', 'Sign in first');
  const email = request.auth.token.email || '';
  if (await holds(database, request.auth.uid)) {
    throw new HttpsError('failed-precondition', 'Turn off uninstall protection before deleting your account');
  }
  const entry = await markForDeletion(database, request.auth.uid, email, Date.now());
  return { requestedAt: entry.requestedAt, deleteAt: entry.deleteAt };
});

exports.guardian = onCall({ region: 'us-central1', secrets: [guardianKey] }, async request => {
  try {
    const context = { db: database, secretText: guardianKey.value(), auth: request.auth, now: Date.now() };
    return await handle(context, request.data);
  } catch (error) {
    if (error instanceof GuardianError) throw new HttpsError(error.code, error.message);
    console.error(`guardian failed: ${error && error.message}`);
    throw new HttpsError('internal', 'That could not be done. Try again');
  }
});

exports.eraseDeletedAccounts = onSchedule({ region: 'us-central1', schedule: 'every 24 hours' }, async () => {
  const outcome = await eraseDue(database, admin.auth(), Date.now());
  console.log(`accounts erased: ${outcome.done.length}, failed: ${outcome.failed.length}`);
  for (const failure of outcome.failed) console.error(`erase failed for ${failure.uid}: ${failure.message}`);
});
