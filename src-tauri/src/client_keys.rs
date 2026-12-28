use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;

const FOLDER: &str = ".eagleblocker";
const FILE_NAME: &str = "google-client";

pub type Keys = (String, String);

#[derive(Debug, PartialEq)]
pub enum Source {
    Environment,
    File,
}

pub fn keys_in(content: &str) -> Option<Keys> {
    let file: Value = serde_json::from_str(content.trim_start_matches('\u{feff}')).ok()?;
    let client = file.get("installed").or_else(|| file.get("web"))?;
    let read = |key: &str| client.get(key).and_then(Value::as_str).filter(|value| usable(value)).map(str::to_string);
    Some((read("client_id")?, read("client_secret")?))
}

fn usable(value: &str) -> bool {
    !value.is_empty() && !value.contains(char::is_whitespace)
}

pub fn choose(
    from_environment: Option<Keys>,
    stored: Option<String>,
    decrypt: impl Fn(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<(Source, Keys), String> {
    if let Some(keys) = from_environment.filter(|(id, secret)| usable(id) && usable(secret)) {
        return Ok((Source::Environment, keys));
    }
    let stored = stored.ok_or("there is no saved key file")?;
    let sealed = STANDARD.decode(stored.trim()).map_err(|_| "the saved key file is damaged")?;
    let opened = decrypt(&sealed).map_err(|_| "the saved key file cannot be opened by this Windows account")?;
    let keys = String::from_utf8(opened).ok().and_then(|content| keys_in(&content));
    Ok((Source::File, keys.ok_or("the saved key file does not hold both keys")?))
}

pub fn location(home: &Path) -> PathBuf {
    home.join(FOLDER).join(FILE_NAME)
}

pub fn required(profile: &str) -> bool {
    profile == "release"
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = r#"{"installed":{"client_id":"id","client_secret":"secret"}}"#;

    fn keys() -> Keys {
        ("id".to_string(), "secret".to_string())
    }

    fn unseal(sealed: &[u8]) -> Result<Vec<u8>, String> {
        Ok(sealed.iter().rev().copied().collect())
    }

    fn sealed(content: &str) -> Option<String> {
        Some(STANDARD.encode(content.bytes().rev().collect::<Vec<u8>>()))
    }

    #[test]
    fn both_keys_are_needed() {
        assert_eq!(keys_in(CLIENT), Some(keys()));
        assert_eq!(keys_in(r#"{"web":{"client_id":"id","client_secret":"secret"}}"#), Some(keys()));
        assert_eq!(keys_in(r#"{"installed":{"client_id":"id"}}"#), None);
        assert_eq!(keys_in(r#"{"installed":{"client_id":"id","client_secret":"a\nb"}}"#), None);
        assert_eq!(keys_in("not json"), None);
    }

    #[test]
    fn the_saved_file_is_decrypted_and_named_as_the_source() {
        assert_eq!(choose(None, sealed(CLIENT), unseal), Ok((Source::File, keys())));
    }

    #[test]
    fn keys_set_by_hand_win_and_are_named_as_the_source() {
        let by_hand = ("a".to_string(), "b".to_string());
        assert_eq!(choose(Some(by_hand.clone()), sealed(CLIENT), unseal), Ok((Source::Environment, by_hand)));
        let blank = Some((String::new(), "b".to_string()));
        assert_eq!(choose(blank, sealed(CLIENT), unseal), Ok((Source::File, keys())));
    }

    #[test]
    fn a_missing_damaged_or_foreign_file_gives_no_keys() {
        assert!(choose(None, None, unseal).is_err());
        assert!(choose(None, Some("%%%".to_string()), unseal).is_err());
        assert!(choose(None, sealed("{}"), unseal).is_err());
        assert!(choose(None, sealed(CLIENT), |_| Err("wrong account".to_string())).is_err());
    }

    #[test]
    fn the_keys_live_in_one_place_in_the_user_folder() {
        assert_eq!(location(Path::new("home")), Path::new("home").join(".eagleblocker").join("google-client"));
    }

    #[test]
    fn only_release_builds_insist_on_the_keys() {
        assert!(required("release"));
        assert!(!required("debug"));
    }
}
