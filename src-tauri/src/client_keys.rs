use serde_json::Value;

pub const FILE_PREFIX: &str = "client_secret_827786026036-";

pub fn is_client_file(name: &str) -> bool {
    name.starts_with(FILE_PREFIX) && name.ends_with(".json")
}

pub fn keys_in(content: &str) -> Option<(String, String)> {
    let file: Value = serde_json::from_str(content).ok()?;
    let client = file.get("installed").or_else(|| file.get("web"))?;
    let read = |key: &str| {
        client
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && !value.contains(char::is_whitespace))
            .map(str::to_string)
    };
    Some((read("client_id")?, read("client_secret")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_projects_client_file_is_picked_up() {
        assert!(is_client_file("client_secret_827786026036-abc.apps.googleusercontent.com.json"));
        assert!(!is_client_file("client_secret_111-abc.json"));
        assert!(!is_client_file("client_secret_827786026036-abc.txt"));
    }

    #[test]
    fn both_keys_are_needed() {
        let keys = Some(("id".to_string(), "secret".to_string()));
        assert_eq!(keys_in(r#"{"installed":{"client_id":"id","client_secret":"secret"}}"#), keys);
        assert_eq!(keys_in(r#"{"web":{"client_id":"id","client_secret":"secret"}}"#), keys);
        assert_eq!(keys_in(r#"{"installed":{"client_id":"id"}}"#), None);
        assert_eq!(keys_in(r#"{"installed":{"client_id":"id","client_secret":"a\nb"}}"#), None);
        assert_eq!(keys_in("not json"), None);
    }
}
