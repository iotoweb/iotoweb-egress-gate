//! A last look at the app's own words before the gate sends them outside: keys, card numbers, bank accounts, the
//! company's forbidden words, also when they were encoded or broken up with invisible characters.
//!
//! This is the weakest part of the gate, and it is meant to be: somebody who can write free text can always find words
//! no scanner knows. What really holds is that the app only ever had the values the gate let it have, and that the
//! rules limit how much text may go out.

use base64::{Engine as _, engine::general_purpose as b64};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// How often an encoded text is opened to look inside.
const DEEP: usize = 3;
/// One unbroken string this long that no person would read.
const UNREADABLE: usize = 160;

struct Looks {
    key: Regex,
    digits: Regex,
    ssn: Regex,
    packed: Regex,
    percent: Regex,
}

fn looks() -> &'static Looks {
    static LOOKS: OnceLock<Looks> = OnceLock::new();
    LOOKS.get_or_init(|| {
        let r = |s: &str| Regex::new(s).expect("a pattern of our own");
        Looks {
            key: r(concat!(
                r"-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_\w{40,}|",
                r"\bsk[-_](?:live_|test_|ant-|proj-)?[A-Za-z0-9_-]{20,}|\bxox[abeoprs]-[A-Za-z0-9-]{10,}|\bAIza[\w-]{35}|",
                r"\bglpat-[\w-]{20,}|\bnpm_[A-Za-z0-9]{36}|\bya29\.[\w-]{20,}|\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}",
            )),
            digits: r(r"\d+(?:[ .\-]\d+)*"),
            ssn: r(r"\b(\d{3})-(\d{2})-(\d{4})\b"),
            packed: r(r"[A-Za-z0-9+/_-]{20,}={0,2}"),
            percent: r(r"(?:%[0-9A-Fa-f]{2}|[\w.~-]){9,}"),
        }
    })
}

/// Characters nobody sees on a screen: a way to hide a message, or to cut a word in two.
fn invisible(c: char) -> bool {
    matches!(c, '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{E0000}'..='\u{E0FFF}')
}

/// The digits of other scripts are digits too: ٤٠٠٠, ４０００, 𝟒𝟎𝟎𝟎.
fn plain_digit(c: char) -> char {
    let c32 = c as u32;
    let zero = match c32 {
        0x660..=0x669 => 0x660,
        0x6F0..=0x6F9 => 0x6F0,
        0xFF10..=0xFF19 => 0xFF10,
        0x1D7CE..=0x1D7FF => 0x1D7CE + (c32 - 0x1D7CE) / 10 * 10,
        // From Devanagari to Malayalam every block has its digits at the same place
        0x966..=0xD6F if (c32 & 0x7F) >= 0x66 && (c32 & 0x7F) <= 0x6F => c32 & !0x7F | 0x66,
        _ => return c,
    };
    char::from_digit(c32 - zero, 10).unwrap_or(c)
}

/// A payment card: how it begins, how long it then is, and its check digit.
fn is_card(digits: &[u32]) -> bool {
    if digits.len() < 13 {
        return false;
    }
    let begins = digits[..4].iter().fold(0, |n, d| n * 10 + d);
    let long: &[usize] = match begins {
        4000..=4999 => &[13, 16, 19],
        5000..=5999 | 2221..=2720 | 3500..=3599 => &[16],
        3400..=3499 | 3700..=3799 => &[15],
        3000..=3099 | 3600..=3699 | 3800..=3999 => &[14],
        6000..=6999 => &[16, 17, 18, 19],
        _ => &[],
    };
    let sum: u32 =
        digits.iter().rev().enumerate().map(|(i, d)| if i % 2 == 1 { d * 2 - 9 * (d * 2 / 10) } else { *d }).sum();
    long.contains(&digits.len()) && sum.is_multiple_of(10) && digits.iter().collect::<BTreeSet<_>>().len() > 1
}

/// Written in one piece, in groups of one size, or as the cards with 14 and 15 digits are printed. Dates and times side
/// by side are digits in groups too, but uneven ones. (Of 3000 real comments 6 set this off before, none do now.)
fn evenly(groups: &[usize]) -> bool {
    let (last, rest) = groups.split_last().expect("never empty");
    rest.iter().all(|n| *n == rest[0] && last <= n) || matches!(groups, [4, 6, 4 | 5])
}

fn holds_card(written: &str) -> bool {
    let groups: Vec<Vec<u32>> = written
        .split(|c: char| !c.is_ascii_digit())
        .map(|g| g.chars().filter_map(|c| c.to_digit(10)).collect())
        .collect();
    (0..groups.len()).any(|i| {
        let (mut run, mut sizes) = (Vec::new(), Vec::new());
        groups[i..].iter().take(19).any(|g| {
            run.extend(g);
            sizes.push(g.len());
            is_card(&run) && evenly(&sizes)
        })
    })
}

/// Country, and how long its account numbers are (the IBAN registry).
const IBAN: &str = "AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DK18 DO28 EE20 EG29 ES24 \
    FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 \
    LU20 LV21 LY25 MC27 MD24 ME22 MK19 MR27 MT31 MU30 NL18 NO15 PK24 PL28 PS29 PT25 QA29 RO24 RS22 SA24 SC31 SE24 SI19 \
    SK24 SM27 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20";

/// The check every bank account number of this kind has (ISO 7064), on letters and digits only.
fn is_iban(s: &str) -> bool {
    let long =
        || IBAN.split_whitespace().any(|c| s[..2].eq_ignore_ascii_case(&c[..2]) && c[2..].parse() == Ok(s.len()));
    s.len() >= 15
        && long()
        && s[4..].chars().chain(s[..4].chars()).fold(0u32, |r, c| {
            let v = c.to_digit(36).unwrap_or(0);
            if v > 9 { (r * 100 + v) % 97 } else { (r * 10 + v) % 97 }
        }) == 1
}

/// Bank accounts are written in groups of four, and ordinary words follow them.
fn holds_iban(text: &str) -> bool {
    let groups: Vec<&str> = text.split(|c: char| !c.is_ascii_alphanumeric()).filter(|g| !g.is_empty()).collect();
    (0..groups.len()).any(|i| {
        let g = groups[i].as_bytes();
        let starts =
            g.len() >= 4 && g[..2].iter().all(u8::is_ascii_alphabetic) && g[2..4].iter().all(u8::is_ascii_digit);
        let (mut run, mut sizes) = (String::new(), Vec::new());
        starts
            && groups[i..].iter().take(9).any(|g| {
                run.push_str(g);
                sizes.push(g.len());
                is_iban(&run) && evenly(&sizes)
            })
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    s.len()
        .is_multiple_of(2)
        .then(|| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect())?
}

fn unpercent(s: &str) -> Vec<u8> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        match (b[i], s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3
            }
            (c, _) => {
                out.push(c);
                i += 1
            }
        }
    }
    out
}

/// What was packed, if it reads like text.
fn as_text(bytes: Vec<u8>) -> Option<String> {
    let s = String::from_utf8(bytes).ok()?;
    let good = s.chars().filter(|c| !c.is_control() || c.is_whitespace()).count();
    (s.len() >= 9 && good * 10 >= s.chars().count() * 9).then_some(s)
}

fn inside(s: &str) -> Vec<String> {
    let l = looks();
    let mut out: Vec<String> = Vec::new();
    for m in l.packed.find_iter(s).map(|m| m.as_str()) {
        let bare = m.trim_end_matches('=');
        out.extend(unhex(bare).and_then(as_text));
        // A longer string can begin in the middle of a word, so each of the four places it can start is tried.
        for skip in 0..4.min(bare.len()) {
            let part = &bare[skip..bare.len() - if (bare.len() - skip) % 4 == 1 { 1 } else { 0 }];
            let loose = b64::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true);
            for alphabet in [&base64::alphabet::STANDARD, &base64::alphabet::URL_SAFE] {
                let how = loose.with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone);
                out.extend(b64::GeneralPurpose::new(alphabet, how).decode(part).ok().and_then(as_text));
            }
        }
    }
    for m in l.percent.find_iter(s).map(|m| m.as_str()).filter(|m| m.contains('%')) {
        out.extend(as_text(unpercent(m)));
    }
    out.sort();
    out.dedup();
    out
}

fn letters(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

fn look(s: &str, never: &[String], depth: usize, found: &mut BTreeSet<&'static str>) {
    let l = looks();
    let seen: String = s.chars().filter(|c| !invisible(*c)).map(plain_digit).collect();
    if s.chars().filter(|c| invisible(*c)).count() > 8 || s.chars().any(|c| ('\u{E0000}'..='\u{E007F}').contains(&c)) {
        found.insert("hidden characters");
    }
    if l.key.is_match(&seen) {
        found.insert("a key or password");
    }
    if l.digits.find_iter(&seen).any(|m| holds_card(m.as_str())) {
        found.insert("a card number");
    }
    if holds_iban(&seen) {
        found.insert("a bank account");
    }
    for c in l.ssn.captures_iter(&seen) {
        if !matches!(&c[1], "000" | "666") && !c[1].starts_with('9') && &c[2] != "00" && &c[3] != "0000" {
            found.insert("a social security number");
        }
    }
    let plain = letters(&seen);
    if never.iter().map(|w| letters(w)).any(|w| !w.is_empty() && plain.contains(&w)) {
        found.insert("a word that must not go out");
    }
    let parts = if depth > 0 { inside(&seen) } else { vec![] };
    // A long address is readable: it has a slash every few letters, packed text one in 64.
    let unreadable = |m: &str| m.len() >= UNREADABLE && m.matches('/').count() <= m.len() / 20;
    if parts.is_empty() && l.packed.find_iter(&seen).any(|m| unreadable(m.as_str())) {
        found.insert("a long unreadable string");
    }
    for p in parts {
        look(&p, never, depth - 1, found);
    }
}

/// What in this text must not go out. Empty: nothing was found, which is not the same as nothing being there.
pub fn problems(text: &str, never_say: &[String]) -> Vec<&'static str> {
    let mut found = BTreeSet::new();
    look(text, never_say, DEEP, &mut found);
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(text: &str) -> Vec<&'static str> {
        problems(text, &["Project Falcon".to_string()])
    }

    #[test]
    fn it_finds_what_must_not_go_out() {
        // Put together here: a whole made-up key in a file sets off every scanner that reads the repository.
        let aws = format!("{}{}", "AKIA", "Z7QF2MLX9KDWP3RT");
        let card = "4111-1111 1111.1111";
        assert_eq!(has(&format!("use {aws} please")), ["a key or password"]);
        assert_eq!(has(&format!("card {card}")), ["a card number"]);
        assert_eq!(has(&format!("order 12 {card} 2027-01-01")), ["a card number"]);
        assert_eq!(has("amex 3782 822463 10005, diners 3056 930902 5904"), ["a card number"]);
        assert_eq!(has("IBAN:GB82WEST12345698765432."), ["a bank account"]);
        assert_eq!(has("٤١١١ ١١١١ ١١١١ ١١١١"), ["a card number"]);
        assert_eq!(has("४१११ ११११ ११११ ११११"), ["a card number"]);
        assert_eq!(has("𝟒𝟏𝟏𝟏 𝟏𝟏𝟏𝟏 𝟏𝟏𝟏𝟏 𝟏𝟏𝟏𝟏"), ["a card number"]);
        assert_eq!(has("pay DE89 3704 0044 0532 0130 00 today"), ["a bank account"]);
        assert_eq!(has("her number is 219-09-9999"), ["a social security number"]);
        assert_eq!(has("about PROJECT  f\u{200B}alcon"), ["a word that must not go out"]);
        let once = b64::STANDARD.encode(format!("the card is {card} ok"));
        assert_eq!(has(&once), ["a card number"]);
        assert_eq!(has(&b64::URL_SAFE_NO_PAD.encode(format!("x{once}"))), ["a card number"]);
        assert_eq!(
            has(&format!("id{}", crate::crypto::hex(card.as_bytes()))),
            Vec::<&str>::new(),
            "odd start: a limit"
        );
        assert_eq!(has(&crate::crypto::hex(card.as_bytes())), ["a card number"]);
        assert_eq!(has("card%3A%204111%201111%201111%201111"), ["a card number"]);
        assert_eq!(has("hi\u{E0041}\u{E0042}"), ["hidden characters"]);
        // Noise can hold a card number by chance too, so only this one is asked for.
        let unreadable = |s: &str| has(s).contains(&"a long unreadable string");
        let noise: Vec<[u8; 150]> = (0..200).map(|_| crate::crypto::random()).collect();
        assert!(noise.iter().all(|n| unreadable(&crate::crypto::hex(n))));
        // By chance one in some thousands has as many slashes as an address.
        let found = noise.iter().filter(|n| unreadable(&b64::STANDARD.encode(n))).count();
        assert!(found > 190, "{found} of 200");
    }

    #[test]
    fn it_leaves_ordinary_mail_alone() {
        for s in [
            "Hi Sam, the order 1234567890123456 left on 2026-12-24 at 14:05. Call +49 30 901820 if it is late.",
            "See https://example.com/a/very/long/path/with-many-words-in-it/and/some/more/of-them?ref=mail&id=99182",
            "Invoice INV-2026-00412, 1,299.00 EUR, tracking 00340434161094042557.",
            "12-23 14:49:20.248 17618 17618 D GodotIM, Screenshot_2026-12-25-13-19-02-848, Screenshot 20261228-134031",
            "ids dc441ad5-14de-4fc6-9721-5ca9dfc2a965 and ff583be7-167b-48eb-8372-f4dffa155eac, at 1798556442733 1 262.13",
            "[c](https://github.com/a/b/blob/6a19cca56475dbfba1478ee68d7bd0c2ef891da1/engine/src/flutter/shell/platform/android/android_surface_gl_impeller_and_some_more/of/it.cc#L210-L224)",
            "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 fixed the login",
            "",
        ] {
            assert_eq!(has(s), Vec::<&str>::new(), "{s}");
        }
    }
}
