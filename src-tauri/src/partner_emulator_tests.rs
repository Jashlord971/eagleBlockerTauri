use std::cell::RefCell;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};

use crate::accountability::{self, Me, State};
use crate::firebase_ops::{Database, Session};
use crate::installed_apps::InstalledApp;
use crate::partner_edits::{self, tests::FakeTarget, Edit};

struct Emulator {
    host: String,
}

impl Emulator {
    fn url(&self, path: &str) -> String {
        format!("http://{}/{path}.json?ns=demo-rules-default-rtdb", self.host)
    }
}

impl Database for Emulator {
    fn get(&self, path: &str, token: &str) -> Result<Value, String> {
        let text = ureq::get(&self.url(path))
            .query("auth", token)
            .call()
            .map_err(|e| format!("read of {path} refused: {e}"))?
            .into_string()
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    fn update(&self, path: &str, token: &str, changes: &Value) -> Result<(), String> {
        ureq::patch(&self.url(path))
            .query("auth", token)
            .send_string(&changes.to_string())
            .map(|_| ())
            .map_err(|e| format!("write to {path} refused: {e}"))
    }

    fn refresh(&self, _: &str) -> Result<Session, String> {
        Err("not used".to_string())
    }
}

fn person(uid: &str) -> Me {
    let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let email = format!("{uid}@example.com");
    let claims = json!({ "sub": uid, "user_id": uid, "email": email, "email_verified": true, "iat": 0, "exp": 4_102_444_800u64 });
    Me { uid: uid.to_string(), token: format!("{}.{}.", part(json!({ "alg": "none", "typ": "JWT" })), part(claims)), email }
}

fn state(uid: &str) -> State {
    State { uid: uid.to_string(), ..State::default() }
}

#[test]
#[ignore = "needs the Firebase database emulator"]
fn a_partner_manages_a_mentee_through_the_real_rules() {
    let host = std::env::var("FIREBASE_DATABASE_EMULATOR_HOST").expect("start the database emulator first");
    let database = Emulator { host };
    ureq::put(&database.url(".settings/rules"))
        .set("Authorization", "Bearer owner")
        .send_string(include_str!("../../firebase/database.rules.json"))
        .expect("the rules were not accepted");

    let (sam, pat, eve) = (person("sam"), person("pat"), person("eve"));
    let (mut sams, mut pats, mut eves) = (state("sam"), state("pat"), state("eve"));
    let shared = json!({ "settings": { "delayTimeOut": 180000 }, "lists": { "blockedWebsites": ["old.com"] } });
    accountability::sync(&database, &pat, &mut pats, &shared).unwrap();
    accountability::sync(&database, &sam, &mut sams, &shared).unwrap();
    accountability::sync(&database, &eve, &mut eves, &shared).unwrap();

    accountability::invite(&database, &sam, &mut sams, &pat.email, "i1", 0).unwrap();
    accountability::respond(&database, &pat, "i1", true, "i2").unwrap();
    accountability::sync(&database, &sam, &mut sams, &shared).unwrap();
    assert_eq!(sams.partner.as_ref().map(|partner| partner.uid.as_str()), Some("pat"));

    let apps = || vec![InstalledApp { display_name: "Game".into(), process_name: "game.exe".into(), path: String::new(), icon: None }];
    accountability::publish_apps(&database, &sam, &mut sams, u64::MAX / 2, &apps).unwrap();
    let seen = accountability::mentee(&database, &pat, "sam").unwrap();
    assert_eq!(seen["lists"]["blockedWebsites"], json!(["old.com"]));
    assert_eq!(seen["apps"][0]["processName"], json!("game.exe"));

    let edits = vec![
        Edit::Switch { key: crate::SCREEN_KEY.to_string(), on: true },
        Edit::Delay { ms: 3_600_000 },
        Edit::OverlayTimeout { ms: 30_000 },
        Edit::OverlayMessage { message: "Keep going".to_string() },
        Edit::Website { site: "bad.com".to_string(), allowed: false, add: true },
        Edit::Website { site: "old.com".to_string(), allowed: false, add: false },
        Edit::App { process_name: "game.exe".to_string(), display_name: "Game".to_string(), path: String::new(), add: true },
    ];
    accountability::send_edits(&database, &pat, "sam", &edits, "e1").unwrap();

    assert!(accountability::send_edits(&database, &eve, "sam", &edits, "e2").is_err());
    let forged = json!({ "e3": { "fromUid": "eve", "edits": "[]", "at": 1 } });
    assert!(database.update("edits/sam", &eve.token, &forged).is_err());
    assert!(database.get("edits/sam", &eve.token).is_err());
    let queued = accountability::mentee(&database, &pat, "sam").unwrap()["pending"].clone();
    assert_eq!(queued.as_array().map(Vec::len), Some(edits.len()));
    accountability::send_edits(&database, &pat, "sam", &[Edit::Delay { ms: 7_200_000 }], "e6").unwrap();
    accountability::cancel_edit(&database, &pat, "sam", "e6-000").unwrap();
    accountability::send_edits(&database, &pat, "sam", &[edits[1].clone()], "e7").unwrap();
    assert!(database.update("shared/sam", &pat.token, &json!({ "settings": {} })).is_err());
    assert!(database.get("users/sam", &pat.token).is_err());

    let told = database.get("notifications/sam/e1", &sam.token).unwrap();
    assert_eq!(told["action"], json!("partner_changes"));

    let taken = accountability::take_edits(&database, &sam, &sams).unwrap();
    assert_eq!(taken.edits.len(), edits.len());
    assert!(edits.iter().all(|edit| taken.edits.contains(edit)));

    let blocks: Map<String, Value> = shared["lists"].as_object().cloned().unwrap();
    let target = FakeTarget { blocks: RefCell::new(blocks), failing: "overlay", ..FakeTarget::default() };
    let failures = partner_edits::apply(&taken.edits, &target);
    assert_eq!(target.blocks.borrow()["blockedWebsites"], json!(["bad.com"]));
    assert_eq!(target.blocks.borrow()["blockedApps"][0]["processName"], json!("game.exe"));
    assert_eq!(
        *target.done.borrow(),
        [format!("on {}", crate::SCREEN_KEY), "message Keep going".to_string(), "delay 3600000".to_string()]
    );

    accountability::finish_edits(&database, &sam, &taken.ids, &shared, &failures).unwrap();
    let after = accountability::mentee(&database, &pat, "sam").unwrap();
    assert_eq!(after["pending"], json!([]));
    assert_eq!(after["failed"][0]["edit"]["type"], json!("overlayTimeout"));
    assert_eq!(database.get("edits/sam", &sam.token).unwrap(), Value::Null);

    accountability::report_failures(&database, &sam, &sams, &failures, "f1").unwrap();
    let reported = database.get("notifications/pat/f1", &pat.token).unwrap();
    assert_eq!(reported["summary"], json!("Could not apply:\nBlock screen time set to 30 seconds: denied"));

    accountability::remove_mentee(&database, &pat, "sam", "r1").unwrap();
    assert!(accountability::send_edits(&database, &pat, "sam", &edits, "e4").is_err());
    let late = json!({ "e5": { "fromUid": "pat", "edits": "[]", "at": 1 } });
    assert!(database.update("edits/sam", &pat.token, &late).is_err());
    assert!(accountability::mentee(&database, &pat, "sam").is_err());
}
