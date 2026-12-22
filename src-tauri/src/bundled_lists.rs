use std::borrow::Cow;
use std::sync::Arc;

use once_cell::sync::Lazy;

const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const PRIME: u64 = 0x0000_0100_0000_01b3;
const MIX: u64 = 0xd6e8_feb8_6659_fd93;
const ENTRY: usize = 8;

const PORN: &[u8] = include_bytes!("../blocklists/porn.bin");
const ADS: &[u8] = include_bytes!("../blocklists/ads.bin");
const MALWARE: &[u8] = include_bytes!("../blocklists/malware.bin");
const GAMBLING: &[u8] = include_bytes!("../blocklists/gambling.bin");
const MIXED: &str = include_str!("../blocklists/mixed_sites.txt");

pub fn hash(name: &str) -> u64 {
    let mut value = OFFSET;
    for byte in name.bytes() {
        value ^= u64::from(byte);
        value = value.wrapping_mul(PRIME);
    }
    value ^= value >> 32;
    value = value.wrapping_mul(MIX);
    value ^ (value >> 32)
}

pub struct HashedSet {
    bytes: Cow<'static, [u8]>,
}

impl HashedSet {
    pub fn from_bytes(bytes: &'static [u8]) -> HashedSet {
        HashedSet { bytes: Cow::Borrowed(bytes) }
    }

    #[cfg(test)]
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> HashedSet {
        let mut hashes: Vec<u64> = names.into_iter().map(hash).collect();
        hashes.sort_unstable();
        hashes.dedup();
        let bytes = hashes.into_iter().flat_map(u64::to_le_bytes).collect();
        HashedSet { bytes: Cow::Owned(bytes) }
    }

    pub fn len(&self) -> usize {
        self.bytes.len() / ENTRY
    }

    fn at(&self, index: usize) -> u64 {
        let start = index * ENTRY;
        let mut raw = [0u8; ENTRY];
        raw.copy_from_slice(&self.bytes[start..start + ENTRY]);
        u64::from_le_bytes(raw)
    }

    pub fn contains(&self, name: &str) -> bool {
        let target = hash(name);
        let (mut low, mut high) = (0usize, self.len());
        while low < high {
            let middle = low + (high - low) / 2;
            let found = self.at(middle);
            if found == target {
                return true;
            }
            if found < target {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        false
    }

    #[cfg(test)]
    pub fn is_sorted(&self) -> bool {
        (1..self.len()).all(|index| self.at(index - 1) < self.at(index))
    }
}

pub struct Lists {
    sets: Vec<HashedSet>,
}

impl Lists {
    pub fn new(sets: Vec<HashedSet>) -> Lists {
        Lists { sets }
    }

    pub fn contains(&self, name: &str) -> bool {
        self.sets.iter().any(|set| set.contains(name))
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.sets.iter().map(HashedSet::len).sum()
    }
}

static BUNDLED: Lazy<Arc<Lists>> = Lazy::new(|| {
    Arc::new(Lists::new(vec![
        HashedSet::from_bytes(PORN),
        HashedSet::from_bytes(GAMBLING),
        HashedSet::from_bytes(MALWARE),
        HashedSet::from_bytes(ADS),
    ]))
});

pub fn bundled() -> Arc<Lists> {
    Arc::clone(&BUNDLED)
}

pub fn mixed_sites() -> impl Iterator<Item = &'static str> {
    MIXED.lines().map(str::trim).filter(|line| !line.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESSENTIAL: &str = include_str!("../blocklists/essential.txt");

    #[test]
    fn the_hash_matches_the_one_the_generator_writes() {
        assert_eq!(hash("example.com"), 0xeb84_df04_8d12_5abb);
        assert_eq!(hash("wikipedia.org"), 0x59a1_471e_81f0_1cd0);
    }

    #[test]
    fn a_set_finds_what_was_put_in_and_nothing_near_it() {
        let set = HashedSet::from_names(["bad.example", "worse.example", "bad.example"]);
        assert_eq!(set.len(), 2);
        assert!(set.is_sorted());
        assert!(set.contains("bad.example"));
        assert!(set.contains("worse.example"));
        assert!(!set.contains("good.example"));
        assert!(!set.contains("ad.example"));
        assert!(!set.contains("example"));
    }

    #[test]
    fn an_empty_set_matches_nothing() {
        let set = HashedSet::from_names([]);
        assert_eq!(set.len(), 0);
        assert!(!set.contains("anything.example"));
    }

    #[test]
    fn several_sets_are_searched_together() {
        let lists = Lists::new(vec![HashedSet::from_names(["a.example"]), HashedSet::from_names(["b.example"])]);
        assert_eq!(lists.len(), 2);
        assert!(lists.contains("a.example"));
        assert!(lists.contains("b.example"));
        assert!(!lists.contains("c.example"));
    }

    #[test]
    fn the_shipped_lists_are_sorted_and_not_empty() {
        let lists = bundled();
        assert!(lists.len() > 100_000);
        for set in &lists.sets {
            assert!(set.len() > 0);
            assert!(set.is_sorted());
        }
    }

    #[test]
    fn the_shipped_lists_never_hold_an_essential_domain() {
        let lists = bundled();
        let essential: Vec<&str> = ESSENTIAL.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
        assert!(essential.len() > 20);
        for domain in essential {
            assert!(!lists.contains(domain), "{domain} is in a bundled list");
        }
    }

    #[test]
    #[ignore]
    fn live_the_shipped_lists_block_their_samples_and_spare_ordinary_sites() {
        use crate::dns_sinkhole::{Rules, Verdict};
        let path = std::env::var("EAGLE_LIST_SAMPLES").expect("EAGLE_LIST_SAMPLES");
        let samples = std::fs::read_to_string(path).unwrap();
        let hold: u64 = std::env::var("EAGLE_HOLD_SECONDS").ok().and_then(|value| value.parse().ok()).unwrap_or(0);

        let started = std::time::Instant::now();
        let mut rules = Rules::default();
        rules.use_lists(bundled());
        println!("rules built in {:?}", started.elapsed());

        let (mut listed, mut listed_blocked, mut subdomain_blocked) = (0usize, 0usize, 0usize);
        let mut clean = Vec::new();
        let mut names = Vec::new();
        for line in samples.lines() {
            let (kind, name) = line.split_once(' ').unwrap();
            names.push(name.to_string());
            if kind == "listed" {
                listed += 1;
                listed_blocked += usize::from(rules.verdict(name) == Verdict::Block);
                subdomain_blocked += usize::from(rules.verdict(&format!("www.cdn.{name}")) == Verdict::Block);
            } else {
                clean.push((name.to_string(), rules.verdict(name) == Verdict::Block));
            }
        }
        println!("listed samples blocked: {listed_blocked} of {listed}; their subdomains blocked: {subdomain_blocked} of {listed}");
        let wrongly: Vec<&str> = clean.iter().filter(|(_, blocked)| *blocked).map(|(name, _)| name.as_str()).collect();
        println!("ordinary sites blocked: {} of {} {:?}", wrongly.len(), clean.len(), wrongly);

        let started = std::time::Instant::now();
        let mut lookups = 0usize;
        for _ in 0..20 {
            for name in &names {
                std::hint::black_box(rules.verdict(name));
                lookups += 1;
            }
        }
        let elapsed = started.elapsed();
        println!("{lookups} lookups in {:?}: {:?} each", elapsed, elapsed / lookups as u32);
        if hold > 0 {
            println!("holding for {hold} s");
            std::thread::sleep(std::time::Duration::from_secs(hold));
        }
        assert_eq!(listed_blocked, listed);
        assert_eq!(subdomain_blocked, listed);
        assert!(wrongly.is_empty());
    }

    #[test]
    fn the_mixed_sites_list_has_the_named_sites_and_no_blank_lines() {
        let sites: Vec<&str> = mixed_sites().collect();
        for site in ["x.com", "twitter.com", "reddit.com", "mastodon.social"] {
            assert!(sites.contains(&site), "{site}");
        }
        assert!(sites.iter().all(|site| site.contains('.') && !site.contains(' ')));
    }
}
