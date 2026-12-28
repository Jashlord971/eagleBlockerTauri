use std::borrow::Cow;
use std::sync::Arc;

use once_cell::sync::Lazy;

const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const PRIME: u64 = 0x0000_0100_0000_01b3;
const MIX: u64 = 0xd6e8_feb8_6659_fd93;
const MAGIC: &[u8; 4] = b"EBL2";
const HEADER: usize = 12;
const BLOCK_LOG2: u32 = 7;
const BLOCK: usize = 1 << BLOCK_LOG2;
const TAIL: usize = 8;
const WINDOW_BITS: usize = 56;
const MAX_QUOTIENT: u64 = 1 << 32;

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
    count: usize,
    rice: u32,
    anchors: usize,
    offsets: usize,
    stream: usize,
}

impl HashedSet {
    pub fn from_bytes(bytes: &'static [u8]) -> HashedSet {
        HashedSet::parse(Cow::Borrowed(bytes))
    }

    fn parse(bytes: Cow<'static, [u8]>) -> HashedSet {
        assert!(bytes.len() >= HEADER && &bytes[..4] == MAGIC, "unreadable blocklist");
        let count = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        let rice = u32::from(bytes[8]);
        assert!(u32::from(bytes[9]) == BLOCK_LOG2 && rice < 64, "unreadable blocklist");
        let blocks = (count + BLOCK - 1) / BLOCK;
        let anchors = HEADER;
        let offsets = anchors + blocks * 8;
        let stream = offsets + blocks * 4;
        assert!(bytes.len() >= stream + TAIL, "unreadable blocklist");
        HashedSet { bytes, count, rice, anchors, offsets, stream }
    }

    #[cfg(test)]
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> HashedSet {
        let mut hashes: Vec<u64> = names.into_iter().map(hash).collect();
        hashes.sort_unstable();
        hashes.dedup();
        HashedSet::parse(Cow::Owned(pack(&hashes)))
    }

    pub fn len(&self) -> usize {
        self.count
    }

    fn blocks(&self) -> usize {
        (self.count + BLOCK - 1) / BLOCK
    }

    fn anchor(&self, block: usize) -> u64 {
        let start = self.anchors + block * 8;
        u64::from_le_bytes(self.bytes[start..start + 8].try_into().unwrap())
    }

    fn offset(&self, block: usize) -> usize {
        let start = self.offsets + block * 4;
        u32::from_le_bytes(self.bytes[start..start + 4].try_into().unwrap()) as usize
    }

    fn window(&self, bit: usize) -> Option<u64> {
        let start = self.stream + (bit >> 3);
        let raw = self.bytes.get(start..start + 8)?;
        Some(u64::from_le_bytes(raw.try_into().unwrap()) >> (bit & 7))
    }

    fn read_bits(&self, position: &mut usize, width: u32) -> Option<u64> {
        if width == 0 {
            return Some(0);
        }
        if width as usize <= WINDOW_BITS {
            let found = self.window(*position)? & ((1u64 << width) - 1);
            *position += width as usize;
            return Some(found);
        }
        let low = self.read_bits(position, 32)?;
        let high = self.read_bits(position, width - 32)?;
        Some(low | (high << 32))
    }

    fn read_gap(&self, position: &mut usize) -> Option<u64> {
        let mut quotient = 0u64;
        loop {
            let found = self.window(*position)?;
            if found != 0 {
                let zeros = found.trailing_zeros();
                quotient += u64::from(zeros);
                *position += zeros as usize + 1;
                break;
            }
            quotient += WINDOW_BITS as u64;
            *position += WINDOW_BITS;
            if quotient > MAX_QUOTIENT {
                return None;
            }
        }
        if quotient > MAX_QUOTIENT {
            return None;
        }
        let remainder = self.read_bits(position, self.rice)?;
        let spread = (u128::from(quotient) << self.rice) | u128::from(remainder);
        u64::try_from(spread + 1).ok()
    }

    fn contains_hash(&self, target: u64) -> bool {
        let (mut low, mut high) = (0usize, self.blocks());
        while low < high {
            let middle = low + (high - low) / 2;
            if self.anchor(middle) <= target {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low == 0 {
            return false;
        }
        let block = low - 1;
        let mut value = self.anchor(block);
        if value == target {
            return true;
        }
        let length = BLOCK.min(self.count - block * BLOCK);
        let mut position = self.offset(block);
        for _ in 1..length {
            let Some(gap) = self.read_gap(&mut position) else {
                return false;
            };
            let Some(next) = value.checked_add(gap) else {
                return false;
            };
            value = next;
            if value >= target {
                return value == target;
            }
        }
        false
    }

    pub fn contains(&self, name: &str) -> bool {
        self.contains_hash(hash(name))
    }

    #[cfg(test)]
    pub fn values(&self) -> Option<Vec<u64>> {
        let mut found = Vec::with_capacity(self.count);
        for block in 0..self.blocks() {
            let mut value = self.anchor(block);
            found.push(value);
            let length = BLOCK.min(self.count - block * BLOCK);
            let mut position = self.offset(block);
            for _ in 1..length {
                value = value.checked_add(self.read_gap(&mut position)?)?;
                found.push(value);
            }
        }
        Some(found)
    }

    #[cfg(test)]
    pub fn is_sorted(&self) -> bool {
        match self.values() {
            Some(values) => values.len() == self.count && values.windows(2).all(|pair| pair[0] < pair[1]),
            None => false,
        }
    }
}

#[cfg(test)]
struct BitWriter {
    bytes: Vec<u8>,
    position: usize,
}

#[cfg(test)]
impl BitWriter {
    fn set(&mut self, bit: usize) {
        if self.bytes.len() <= bit >> 3 {
            self.bytes.resize((bit >> 3) + 1, 0);
        }
        self.bytes[bit >> 3] |= 1 << (bit & 7);
    }

    fn zeros_then_one(&mut self, zeros: u64) {
        self.position += zeros as usize;
        self.set(self.position);
        self.position += 1;
    }

    fn put(&mut self, value: u64, width: u32) {
        for index in 0..width {
            if (value >> index) & 1 == 1 {
                self.set(self.position);
            }
            self.position += 1;
        }
    }
}

#[cfg(test)]
pub fn pack(hashes: &[u64]) -> Vec<u8> {
    let count = hashes.len();
    let blocks = (count + BLOCK - 1) / BLOCK;
    let gaps: Vec<Vec<u64>> = (0..blocks)
        .map(|block| {
            let end = ((block + 1) * BLOCK).min(count);
            (block * BLOCK + 1..end).map(|index| hashes[index] - hashes[index - 1] - 1).collect()
        })
        .collect();
    let rice = (0..64u32)
        .min_by_key(|&width| gaps.iter().flatten().map(|&gap| u128::from(width) + u128::from(gap >> width) + 1).sum::<u128>())
        .unwrap();
    let mut writer = BitWriter { bytes: Vec::new(), position: 0 };
    let mut offsets = Vec::new();
    for block_gaps in &gaps {
        offsets.push(writer.position as u32);
        for &gap in block_gaps {
            writer.zeros_then_one(gap >> rice);
            writer.put(gap & ((1u128 << rice) - 1) as u64, rice);
        }
    }
    writer.bytes.resize((writer.position + 7) / 8, 0);
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.push(rice as u8);
    out.push(BLOCK_LOG2 as u8);
    out.extend_from_slice(&[0, 0]);
    for block in 0..blocks {
        out.extend_from_slice(&hashes[block * BLOCK].to_le_bytes());
    }
    for offset in offsets {
        out.extend_from_slice(&offset.to_le_bytes());
    }
    out.extend_from_slice(&writer.bytes);
    out.extend_from_slice(&[0u8; TAIL]);
    out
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

    fn spread(count: usize, seed: u64) -> Vec<u64> {
        let mut state = seed;
        let mut values: Vec<u64> = (0..count)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                state ^ (state >> 29)
            })
            .collect();
        values.sort_unstable();
        values.dedup();
        values
    }

    fn set_of(values: &[u64]) -> HashedSet {
        HashedSet::parse(Cow::Owned(pack(values)))
    }

    #[test]
    fn sets_of_every_awkward_size_come_back_whole() {
        for count in [0, 1, 2, 3, 127, 128, 129, 255, 256, 257, 1000] {
            let values = spread(count, count as u64 + 7);
            let set = set_of(&values);
            assert_eq!(set.len(), values.len(), "count {count}");
            assert_eq!(set.values().unwrap(), values, "count {count}");
            assert!(set.is_sorted());
        }
    }

    #[test]
    fn every_member_is_found_and_the_numbers_beside_it_are_not() {
        let values = spread(700, 99);
        let set = set_of(&values);
        for &value in &values {
            assert!(set.contains_hash(value));
            if !values.contains(&value.wrapping_add(1)) && value != u64::MAX {
                assert!(!set.contains_hash(value + 1));
            }
            if !values.contains(&value.wrapping_sub(1)) && value != 0 {
                assert!(!set.contains_hash(value - 1));
            }
        }
        assert!(!set.contains_hash(0) || values[0] == 0);
        assert!(!set.contains_hash(u64::MAX) || *values.last().unwrap() == u64::MAX);
    }

    #[test]
    fn the_smallest_and_largest_numbers_and_huge_gaps_survive() {
        let values = vec![0, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX];
        let set = set_of(&values);
        assert_eq!(set.values().unwrap(), values);
        for &value in &values {
            assert!(set.contains_hash(value));
        }
        assert!(!set.contains_hash(2));
        assert!(!set.contains_hash(u64::MAX / 2 + 1));
        assert!(!set.contains_hash(u64::MAX - 2));
    }

    #[test]
    fn a_target_before_the_first_entry_and_after_the_last_is_not_found() {
        let values = vec![1000, 2000, 3000];
        let set = set_of(&values);
        assert!(!set.contains_hash(999));
        assert!(!set.contains_hash(3001));
        assert!(!set.contains_hash(0));
    }

    #[test]
    fn damaged_data_ends_the_search_instead_of_looping() {
        let values = spread(300, 5);
        let mut bytes = pack(&values);
        let start = HEADER + 3 * 8 + 3 * 4;
        for byte in &mut bytes[start..] {
            *byte = 0;
        }
        let set = HashedSet::parse(Cow::Owned(bytes));
        let started = std::time::Instant::now();
        for &value in &values {
            let _ = set.contains_hash(value.wrapping_add(1));
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(set.values().is_none());
    }

    #[test]
    #[should_panic(expected = "unreadable blocklist")]
    fn data_that_is_not_a_packed_list_is_refused() {
        HashedSet::parse(Cow::Owned(vec![0u8; 64]));
    }

    #[test]
    fn the_packed_form_is_smaller_than_eight_bytes_a_number() {
        let values = spread(20_000, 11);
        assert!(pack(&values).len() < values.len() * 8 * 7 / 8);
    }

    #[test]
    #[ignore]
    fn live_the_shipped_lists_hold_exactly_the_numbers_of_the_raw_lists() {
        let directory = std::env::var("EAGLE_RAW_LISTS").expect("EAGLE_RAW_LISTS");
        for (name, packed) in [("porn", PORN), ("ads", ADS), ("malware", MALWARE), ("gambling", GAMBLING)] {
            let raw = std::fs::read(format!("{directory}/{name}.bin")).unwrap();
            let expected: Vec<u64> = raw.chunks_exact(8).map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap())).collect();
            let set = HashedSet::from_bytes(packed);
            let found = set.values().expect(name);
            assert_eq!(found.len(), expected.len(), "{name}");
            assert!(found == expected, "{name} differs");
            let step = (expected.len() / 5000).max(1);
            for value in expected.iter().step_by(step) {
                assert!(set.contains_hash(*value), "{name}");
                assert!(!set.contains_hash(value.wrapping_add(1)) || expected.binary_search(&value.wrapping_add(1)).is_ok(), "{name}");
            }
            println!("{name}: {} entries, {} bytes (raw {})", expected.len(), packed.len(), raw.len());
        }
    }

    #[test]
    #[ignore]
    fn live_packed_lookups_are_timed_against_a_plain_sorted_array() {
        let directory = std::env::var("EAGLE_RAW_LISTS").expect("EAGLE_RAW_LISTS");
        let raw = std::fs::read(format!("{directory}/malware.bin")).unwrap();
        let plain: Vec<u64> = raw.chunks_exact(8).map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap())).collect();
        let set = HashedSet::from_bytes(MALWARE);
        let mut state = 12345u64;
        let mut targets = Vec::new();
        for index in 0..200_000usize {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            targets.push(if index % 2 == 0 { plain[(state >> 11) as usize % plain.len()] } else { state ^ (state >> 29) });
        }
        let started = std::time::Instant::now();
        let mut plain_hits = 0usize;
        for _ in 0..5 {
            for target in &targets {
                plain_hits += usize::from(plain.binary_search(std::hint::black_box(target)).is_ok());
            }
        }
        let plain_time = started.elapsed();
        let started = std::time::Instant::now();
        let mut packed_hits = 0usize;
        for _ in 0..5 {
            for target in &targets {
                packed_hits += usize::from(set.contains_hash(std::hint::black_box(*target)));
            }
        }
        let packed_time = started.elapsed();
        let lookups = targets.len() * 5;
        println!("plain array: {:?} each; packed: {:?} each ({} lookups)", plain_time / lookups as u32, packed_time / lookups as u32, lookups);
        assert_eq!(plain_hits, packed_hits);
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
