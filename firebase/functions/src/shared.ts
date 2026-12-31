import type { FunctionsErrorCode } from 'firebase-functions/v2/https';

export interface Database {
  get(path: string): Promise<any>;
  update(changes: Record<string, unknown>): Promise<void>;
}

export interface Auth {
  uid: string;
  token: { email?: string; firebase?: { sign_in_provider?: string } };
}

export const MAX_DELAY_MS = 90 * 24 * 60 * 60 * 1000;

export class CallError extends Error {
  constructor(readonly code: FunctionsErrorCode, message: string) {
    super(message);
  }
}

export function refuse(code: FunctionsErrorCode, message: string): never {
  throw new CallError(code, message);
}

export function requireGoogle(auth: Auth | null | undefined, message: string): asserts auth is Auth {
  if (!auth) refuse('unauthenticated', 'Sign in first');
  if (auth.token?.firebase?.sign_in_provider !== 'google.com') refuse('permission-denied', message);
}

export async function partnerOf(db: Database, uid: string): Promise<string | null> {
  const partnership = await db.get(`partnerships/${uid}`);
  return partnership?.partnerUid || null;
}

export async function partnerApproved(db: Database, uid: string, requestId: string, settingId: string): Promise<boolean> {
  const partner = await partnerOf(db, uid);
  if (!partner) return false;
  const inbox: Record<string, any> = (await db.get(`notifications/${uid}`)) || {};
  return Object.values(inbox).some(
    note =>
      note.fromUid === partner &&
      note.action === 'change' &&
      note.isRequest === false &&
      note.requestId === requestId &&
      note.settingId === settingId &&
      note.response === true,
  );
}

export function partnerRequest(uid: string, email: string, settingId: string, now: number) {
  return { fromUid: uid, fromEmail: email, action: 'change', isRequest: true, settingId, target: 0, at: now };
}
