use serde_json::{Map, Value};

pub const KEY: &str = "overlayMessage";
pub const MAX_CHARS: usize = 250;
pub const DEFAULT: &str = "Job 31: 1 - I made a covenant with my eyes not to look lustfully at a young woman.";

const STEMS: [&str; 14] = [
    "fuck", "shit", "bitch", "cunt", "pussy", "slut", "wank", "nigger", "faggot", "motherfuck", "asshole", "dickhead", "bullshit", "jackass",
];
const EXACT: [&str; 8] = ["fag", "twat", "tits", "nigga", "niggas", "retard", "retarded", "dumbass"];

fn plain_letter(c: char) -> char {
    match c {
        '@' | '4' => 'a',
        '0' => 'o',
        '1' | '!' | '|' => 'i',
        '3' => 'e',
        '$' | '5' => 's',
        '7' | '+' => 't',
        other => other.to_ascii_lowercase(),
    }
}

fn collapse_long_runs(word: &str) -> String {
    let letters: Vec<char> = word.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < letters.len() {
        let mut end = index;
        while end < letters.len() && letters[end] == letters[index] {
            end += 1;
        }
        let run = end - index;
        for _ in 0..if run >= 3 { 1 } else { run } {
            out.push(letters[index]);
        }
        index = end;
    }
    out
}

fn words_of(message: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    for c in message.chars() {
        let letter = plain_letter(c);
        if letter.is_ascii_alphabetic() {
            current.push(letter);
        } else if !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words.iter().map(|word| collapse_long_runs(word)).collect()
}

fn spaced_out_words(words: &[String]) -> Vec<String> {
    let mut joined = Vec::new();
    let mut index = 0;
    while index < words.len() {
        if words[index].chars().count() != 1 {
            index += 1;
            continue;
        }
        let mut end = index;
        while end < words.len() && words[end].chars().count() == 1 {
            end += 1;
        }
        if end - index >= 3 {
            for start in index..end {
                joined.push(words[start..end].concat());
            }
        }
        index = end;
    }
    joined
}

fn looks_rude(word: &str) -> bool {
    EXACT.contains(&word) || STEMS.iter().any(|stem| word.starts_with(stem))
}

pub fn is_vulgar(message: &str) -> bool {
    let words = words_of(message);
    words.iter().any(|word| looks_rude(word)) || spaced_out_words(&words).iter().any(|word| looks_rude(word))
}

pub fn check(message: &str) -> Result<String, String> {
    let text = message.trim();
    if text.is_empty() {
        return Err("The overlay message cannot be empty.".to_string());
    }
    if text.chars().any(|c| c.is_control()) {
        return Err("The overlay message cannot contain line breaks or control characters.".to_string());
    }
    if text.chars().count() > MAX_CHARS {
        return Err(format!("The overlay message must be {MAX_CHARS} characters or fewer."));
    }
    if is_vulgar(text) {
        return Err("The overlay message has to be clean. Please remove the vulgar language.".to_string());
    }
    Ok(text.to_string())
}

pub fn message_from(prefs: &Map<String, Value>) -> String {
    prefs
        .get(KEY)
        .and_then(Value::as_str)
        .and_then(|saved| check(saved).ok())
        .unwrap_or_else(|| DEFAULT.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_default_verse_is_clean_and_fits() {
        assert_eq!(check(DEFAULT).as_deref(), Ok(DEFAULT));
        assert!(DEFAULT.chars().count() <= MAX_CHARS);
    }

    #[test]
    fn a_normal_message_is_kept_and_trimmed() {
        assert_eq!(check("  Stay strong today.  ").as_deref(), Ok("Stay strong today."));
        assert!(check("Psalm 119:37 - Turn my eyes away from worthless things.").is_ok());
    }

    #[test]
    fn an_empty_or_blank_message_is_refused() {
        assert!(check("").is_err());
        assert!(check("   ").is_err());
    }

    #[test]
    fn the_limit_is_250_characters_counted_as_characters() {
        assert!(check(&"a".repeat(250)).is_ok());
        assert!(check(&"a".repeat(251)).is_err());
        assert!(check(&"é".repeat(250)).is_ok());
        assert!(check(&"é".repeat(251)).is_err());
        assert!(check(&format!("  {}  ", "a".repeat(250))).is_ok());
    }

    #[test]
    fn line_breaks_and_control_characters_are_refused() {
        assert!(check("one\ntwo").is_err());
        assert!(check("one\r\ntwo").is_err());
        assert!(check("tab\there").is_err());
        assert!(check("bell\u{7}").is_err());
    }

    #[test]
    fn clear_vulgarity_is_refused_in_any_case_or_spelling() {
        for bad in [
            "What the fuck",
            "FUCK this",
            "this is shit",
            "f.u.c.k",
            "sh1t happens",
            "$h!t",
            "fuuuuck",
            "you bitch",
            "bullshit",
            "fucking hell",
            "motherfucker",
            "what a c u n t",
            "NiGgEr",
            "stop being a f@ggot",
        ] {
            assert!(check(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ordinary_and_scripture_words_that_only_look_rude_are_allowed() {
        for fine in [
            "Class assignment: assess the passage",
            "Scunthorpe is a town",
            "Before the cock crows you will deny me three times.",
            "The ass saw the angel of the LORD.",
            "A bastard shall not enter the assembly, Deuteronomy 23:2",
            "Proverbs 7: the way of a harlot",
            "Cocktail hour is over",
            "He was a shiitake farmer",
            "Take the high road, Dick",
            "Matthew 5:28 But I tell you that anyone who looks at a woman lustfully has already committed adultery.",
            "Titus 2:12 Say no to ungodliness",
            "Cumberland is in England",
            "Adultery is a sin",
            "Nigeria and Niger are in Africa",
            "Fire retardant paint",
            "I quit porn today",
            "Go to the Passover, a b c d e f",
            "Assess it, then assemble the class",
        ] {
            assert!(check(fine).is_ok(), "{fine}");
        }
    }

    #[test]
    fn a_saved_message_that_is_not_clean_falls_back_to_the_default() {
        let prefs = |value: Value| value.as_object().unwrap().clone();
        assert_eq!(message_from(&Map::new()), DEFAULT);
        assert_eq!(message_from(&prefs(json!({ KEY: "Keep going" }))), "Keep going");
        assert_eq!(message_from(&prefs(json!({ KEY: "this is shit" }))), DEFAULT);
        assert_eq!(message_from(&prefs(json!({ KEY: "" }))), DEFAULT);
        assert_eq!(message_from(&prefs(json!({ KEY: 12 }))), DEFAULT);
        assert_eq!(message_from(&prefs(json!({ KEY: "a".repeat(300) }))), DEFAULT);
    }
}
