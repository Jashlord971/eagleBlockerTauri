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
      "settings": { "delayTimeOutMs": 180000, "blockSettingsSwitch": false, "approvalMode": "delay | partner", "updatedAt": 0 },
      "pendingChanges": [ { "settingId": "", "waitingFor": "delay | partner", "startedAt": 0, "endsAt": 0, "target": 0 } ]
    }
  },
  "emails": { "<email with . as ,>": "<uid>" },
  "invites": { "<menteeUid>": { "<partnerUid>": true } },
  "partnerships": { "<menteeUid>": { "partnerUid": "", "partnerEmail": "" } },
  "mentees": { "<partnerUid>": { "<menteeUid>": "<email>" } },
  "shared": { "<menteeUid>": { "settings": {}, "lists": {}, "lastSeenAt": 0 } },
  "notifications": {
    "<recipientUid>": {
      "<id>": {
        "fromUid": "", "fromEmail": "", "action": "add_partner | remove_partner | change | partner_left | turn_on",
        "isRequest": true, "at": 0, "response": false, "requestId": "",
        "settingId": "", "target": 0, "read": false, "handled": false
      }
    }
  }
}
```

## Rules

- One partner per person. A partnership is created only by the invited person, and removed only by the partner.
- Logging out waits for the time delay or the partner, whichever the user chose.
- With partner approval chosen, going back to a time delay needs the partner. It returns by itself if the partner leaves.
- A change is applied only when the current partner approves exactly what this PC asked for.
- A partner can turn Content Protection and screen protection on, never off. Content Protection needs Settings and App Protection to be on already.
- A partner reads `shared` and their own `notifications`, never `users`.
- `shared` is uploaded only while there is a partner.
- Unlock flags, running timers, previous DNS settings, autostart and raw usage counts stay on the PC.
- One device per account: the newest sign-in takes over and the older PC is signed out.
