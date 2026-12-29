const { onCall, HttpsError } = require('firebase-functions/v2/https');
const { onSchedule } = require('firebase-functions/v2/scheduler');
const admin = require('firebase-admin');
const { markForDeletion, eraseDue } = require('./deletion');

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
  const entry = await markForDeletion(database, request.auth.uid, email, Date.now());
  return { requestedAt: entry.requestedAt, deleteAt: entry.deleteAt };
});

exports.eraseDeletedAccounts = onSchedule({ region: 'us-central1', schedule: 'every 24 hours' }, async () => {
  const outcome = await eraseDue(database, admin.auth(), Date.now());
  console.log(`accounts erased: ${outcome.done.length}, failed: ${outcome.failed.length}`);
  for (const failure of outcome.failed) console.error(`erase failed for ${failure.uid}: ${failure.message}`);
});
