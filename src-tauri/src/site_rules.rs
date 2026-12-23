use serde_json::{Map, Value};

use crate::dns_sinkhole::Rules;

pub const WHITELIST: &str = "whitelistedWebsites";
const BLOCKED: &str = "blockedWebsites";

pub fn plain(site: &str) -> String {
    let name = Rules::normalise(site);
    name.strip_prefix("www.").map(str::to_string).unwrap_or(name)
}

fn names(data: &Map<String, Value>, key: &str) -> Vec<String> {
    data.get(key)
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).map(plain).filter(|name| !name.is_empty()).collect())
        .unwrap_or_default()
}

pub fn whitelisted(data: &Map<String, Value>) -> Vec<String> {
    names(data, WHITELIST).into_iter().filter(|name| crate::is_valid_hostname(name)).collect()
}

pub fn is_blocked(data: &Map<String, Value>, site: &str) -> bool {
    let site = plain(site);
    names(data, BLOCKED).contains(&site)
}

pub fn is_whitelisted(data: &Map<String, Value>, site: &str) -> bool {
    let site = plain(site);
    names(data, WHITELIST).contains(&site)
}

pub fn is_protected(site: &str) -> bool {
    let site = plain(site);
    crate::tor_vpn_domains::DOMAINS
        .iter()
        .chain(crate::BLOCKED_SEARCH.iter())
        .any(|domain| site == *domain || site.ends_with(&format!(".{domain}")))
}

pub fn may_whitelist(data: &Map<String, Value>, site: &str) -> Result<(), String> {
    let site = plain(site);
    if is_protected(&site) {
        return Err(format!("{site} is protected by Eagle Blocker and cannot be whitelisted"));
    }
    if is_blocked(data, &site) {
        return Err(format!("{site} is on the block list. Remove it from Block Websites before whitelisting it"));
    }
    Ok(())
}

pub fn may_block(data: &Map<String, Value>, site: &str) -> Result<(), String> {
    let site = plain(site);
    if is_whitelisted(data, &site) {
        return Err(format!("{site} is on the whitelist. Remove it from Whitelist Websites before blocking it"));
    }
    Ok(())
}

pub fn whitelist_add(data: &mut Map<String, Value>, site: &str, delay: u64) -> Result<bool, String> {
    if delay > 0 {
        return Err("adding a whitelisted website has to wait for the delay".into());
    }
    may_whitelist(data, site)?;
    Ok(crate::add_to_block_list(data, WHITELIST, &plain(site)))
}

pub fn whitelist_remove(data: &mut Map<String, Value>, site: &str) {
    let site = plain(site);
    crate::list_mut(data, WHITELIST).retain(|entry| entry.as_str().map(plain).as_deref() != Some(site.as_str()));
}

pub fn effective_whitelist(data: &Map<String, Value>) -> Vec<String> {
    whitelisted(data)
        .into_iter()
        .filter(|site| !is_protected(site) && !is_blocked(data, site))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn data(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn a_blocked_site_cannot_be_whitelisted_in_any_spelling() {
        let blocked = data(json!({ "blockedWebsites": ["Example.com"] }));
        for site in ["example.com", "EXAMPLE.COM", "www.example.com", "example.com."] {
            assert!(may_whitelist(&blocked, site).is_err(), "{site}");
        }
        assert!(may_whitelist(&blocked, "other.com").is_ok());
        assert!(may_whitelist(&blocked, "sub.example.com").is_ok());
    }

    #[test]
    fn a_whitelisted_site_cannot_be_blocked_in_any_spelling() {
        let listed = data(json!({ "whitelistedWebsites": ["example.com"] }));
        for site in ["example.com", "Example.COM", "www.example.com"] {
            assert!(may_block(&listed, site).is_err(), "{site}");
        }
        assert!(may_block(&listed, "other.com").is_ok());
    }

    #[test]
    fn protected_sites_cannot_be_whitelisted_but_ordinary_ones_can() {
        let empty = Map::new();
        for site in ["torproject.org", "www.torproject.org", "bridges.torproject.org", "nordvpn.com", "yandex.com", "search.yahoo.com"] {
            assert!(is_protected(site), "{site}");
            assert!(may_whitelist(&empty, site).is_err(), "{site}");
        }
        for site in ["example.com", "reddit.com", "nottorproject.org", "x.com"] {
            assert!(!is_protected(site), "{site}");
            assert!(may_whitelist(&empty, site).is_ok(), "{site}");
        }
    }

    #[test]
    fn adding_while_a_delay_is_set_is_refused_and_changes_nothing() {
        let mut list = Map::new();
        assert!(whitelist_add(&mut list, "reddit.com", 180000).is_err());
        assert!(list.is_empty());
    }

    #[test]
    fn adding_with_no_delay_stores_the_plain_name_once() {
        let mut list = Map::new();
        assert_eq!(whitelist_add(&mut list, "WWW.Reddit.com", 0), Ok(true));
        assert_eq!(whitelist_add(&mut list, "reddit.com", 0), Ok(false));
        assert_eq!(list["whitelistedWebsites"], json!(["reddit.com"]));
    }

    #[test]
    fn adding_a_blocked_site_is_refused_even_with_no_delay() {
        let mut list = data(json!({ "blockedWebsites": ["reddit.com"] }));
        assert!(whitelist_add(&mut list, "reddit.com", 0).is_err());
        assert!(!list.contains_key("whitelistedWebsites"));
    }

    #[test]
    fn removing_matches_any_spelling_and_keeps_the_others() {
        let mut list = data(json!({ "whitelistedWebsites": ["reddit.com", "x.com"] }));
        whitelist_remove(&mut list, "WWW.REDDIT.COM");
        assert_eq!(list["whitelistedWebsites"], json!(["x.com"]));
    }

    #[test]
    fn hand_edited_data_never_lets_a_protected_or_blocked_site_through() {
        let list = data(json!({
            "whitelistedWebsites": ["reddit.com", "torproject.org", "yandex.com", "mine.example", "bad host", 7],
            "blockedWebsites": ["mine.example"]
        }));
        assert_eq!(effective_whitelist(&list), vec!["reddit.com".to_string()]);
    }
}
