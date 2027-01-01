# Database structure

Project `eagleblocker-for-pc`, Realtime Database in `us-central1`. Guests store nothing.

```mermaid
flowchart LR
  mentee[Mentee's app] --> users[users/uid: private]
  mentee --> invites[invites]
  mentee --> shared[shared/uid: settings and lists]
  mentee <--> notes[notifications]
  partner[Partner's app] <--> notes
  partner --> links[partnerships and mentees]
  shared --> partner
```

```jsonc
{
  "users": {
    "<uid>": {
      "profile": { "email": "", "createdAt": 0, "schemaVersion": 1 },
      "device": { "id": "", "name": "", "appVersion": "", "signedInAt": 0, "lastSeenAt": 0 },
      "settings": { "delayTimeOutMs": 180000, "blockSettingsSwitch": false, "updatedAt": 0 },
      "lists": { "blockedWebsites": [], "blockedApps": [], "whitelistedWebsites": [], "appUsageLimits": [], "updatedAt": 0 },
      "pendingChanges": [ { "settingId": "", "waitingFor": "delay | partner", "startedAt": 0, "endsAt": 0, "target": 0 } ]
    }
  },
  "emails": { "<email with . as ,>": "<uid>", "<gmail address without dots, + tag or googlemail, with @gmailcom>": "<uid>" },
  "invites": { "<menteeUid>": { "<partnerUid>": true } },
  "partnerships": { "<menteeUid>": { "partnerUid": "", "partnerEmail": "" } },
  "mentees": { "<partnerUid>": { "<menteeUid>": "<email>" } },
  "shared": { "<menteeUid>": { "view": { "settings": {}, "lists": {}, "lastSeenAt": 0, "failed": [], "appliedAt": 0, "appsVersion": "" }, "apps": [] } },
  "edits": { "<menteeUid>": { "<id>": { "fromUid": "", "edits": "[]", "at": 0 } } },
  "notifications": {
    "<recipientUid>": {
      "<id>": {
        "fromUid": "", "fromEmail": "", "action": "add_partner | remove_partner | change | partner_left | turn_on | partner_changes | not_seen | seen_again | app_removed",
        "summary": "",
        "isRequest": true, "at": 0, "response": false, "requestId": "",
        "settingId": "", "target": 0, "read": false, "handled": false
      }
    }
  }
}
```

## Rules

- `guardian/{uid}` holds the uninstall protection password, encrypted with the `GUARDIAN_KEY` secret. No app can read or write it; only the `guardian` function can. A new password waits under `pending` until the PC has tested it, then moves to `active`. It is released only after the delay, timed by the server, or the partner's approval. Losing `GUARDIAN_KEY` loses every stored password.
- One partner per person. A partnership is created only by the invited person, and removed only by the partner.
- Logging out waits for the time delay or the partner, whichever the user chose.
- Each change is approved by a time delay or by the partner, chosen at the time. A waiting request can be cancelled, which removes it from the partner's list.
- A change is applied only when the current partner approves exactly what this PC asked for.
- A partner can turn protections on and off and change the delay, block screen time and message, DNS level, blocked and allowed websites, blocked apps and app limits. They cannot turn Protective Service on or off. Content Protection needs Settings and App Protection.
- A partner's changes wait at `edits/{menteeUid}`. Only the current partner can add one. The partner can read and cancel their own, and the mentee can read and delete them. The mentee's PC applies them without a delay and deletes them afterwards, so an entry that still exists is pending. Anything it could not apply is listed in `shared/{menteeUid}/view/failed`. The result is one write and sends the partner no notification.
- The mentee's installed app names and icons are shared with the partner. The mentee's PC checks them hourly and uploads only when they changed. The partner keeps a copy and downloads them only when `view/appsVersion` differs.
- A partner reads `shared` and their own `notifications`, never `users`.
- Support can put an 8-digit code at `overrideCodes/<uid>`, from the Firebase console. The account holder can use it once to set the delay to 0. They can read and delete it, never create or change it.
- Support can put an 8-digit code at `serviceCodes/<uid>`. It only hides the Protective Service overlay, for 3 days or until the service is restored. It works once and follows the same read and delete rules.
- `shared` is uploaded only while there is a partner.
- A partner is told once when a signed-in PC has not been seen for 3 days, and again when it returns, checked once a day. A PC that is off or offline looks the same as a removed app. Logging out sends nothing. `presence/{uid}` remembers what was sent; only functions can read or write it.
- Uninstalling writes `users/{uid}/device/removedAt`, and the partner is told at once.
- A signed-in PC listens to its own `notifications`, and to a mentee's `shared/{uid}/view` while that mentee's screen is open. It syncs on sign-in, app start, each local change, each notification and hourly.
- Its own `users`, `partnerships`, `mentees` and `edits` are read once and kept in memory. A notification drops all but `users`. Which PC holds the account is always read from the database.
- Signing in to an account that already exists replaces the settings and lists on the PC with the saved ones, even where they are looser, except that a main protection already on for the PC stays as it is. A new account takes the PC's.
- Logging out keeps the main protection settings (Protective DNS, Content Protection, Settings and App Protection, screen protection) and clears the lists, other settings, usage and partner details on the PC. The saved account is kept.
- While logged out nothing is enforced and DNS lookups go to an unfiltered resolver. Signing in again, with Google or without details, resumes enforcement.
- While signed in, changes made on the PC are uploaded, and `users` can only make the PC stricter.
- Protective DNS, Safe Search and the watchdog need the administrator prompt, so a live change in the database never switches them on. Signing in does.
- Unlock flags, running timers, previous DNS settings, autostart and raw usage counts stay on the PC.
- One device per account: a second sign-in is refused until the first logs out. One signed-in account per PC, across its Windows users, while the service runs.
- An account held by another PC can be freed from the refused one, after the saved delay or the partner's approval. `moves/{uid}` holds that request; only the `accountRelease` function can read or write it.
- The delay that function uses is its own copy in `delays/{uid}`, which the holding PC reports to it. A longer delay applies at once; a shorter one only after the old one has passed.
