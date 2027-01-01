//! cargo run --release --example attack
//!
//! How much an attacker gets out who already owns the app: its whole database, every request they like, and the keys of
//! as many people as each line says. Prints a table and writes results/attack.json. The README's numbers are these.

#[path = "../tests/company/mod.rs"]
mod company;
use company::*;
use egress_gate::crypto::{OwnKey, hex, random};
use egress_gate::gate::{self, Answer, Gate};
use egress_gate::{HOUR, server, text};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

/// Decoys are luck. With 40 tries the same line said 775 once and 525 the next time.
const TRIES: usize = 200;
/// So many refusals at the door that guessing stays within two in a hundred of 50%.
const LOOKS: usize = 1200;
const PEOPLE: &[(&str, usize)] = &[("support", 40), ("finance", 6), ("lead", 3)];
const ONE: &str = "support7@example.com";

/// The limits an attacker keeps to: at once, one person's hour and day, everybody's hour and day.
#[derive(Clone, Copy)]
struct Limits {
    at_once: usize,
    hour: usize,
    day: usize,
    all_hour: usize,
    all_day: usize,
}
const NAMES: Limits = Limits { at_once: 25, hour: 80, day: 250, all_hour: 800, all_day: 2000 };
const CARDS: Limits = Limits { at_once: 20, hour: 20, day: 20, all_hour: 100, all_day: 100 };

/// The best a thief can do who knows every limit: count along, take exactly what is allowed, and never ask for more, so
/// nothing but a decoy can give them away. Customers in a random order: nobody can see which ones are decoys.
fn patient(c: &Company, people: &[String], fields: &[&str], l: Limits, hours: usize) -> Loot {
    let mut order: Vec<usize> = (0..c.database.len()).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, (u64::from_le_bytes(random()) % (i as u64 + 1)) as usize);
    }
    let (mut loot, mut next) = (Loot::default(), 0);
    let mut took: BTreeMap<&String, Vec<usize>> = people.iter().map(|p| (p, vec![])).collect();
    let mut all: Vec<usize> = vec![];
    // What was taken in this hour, and in this and the 23 before it
    let used = |v: &[usize]| (v[v.len() - 1], v.iter().rev().take(24).sum::<usize>());
    for hour in 0..hours {
        all.resize(hour + 1, 0);
        took.retain(|p, mine| {
            mine.push(0);
            loop {
                let ((h, d), (ah, ad)) = (used(mine), used(&all));
                let room = [l.at_once, l.hour - h, l.day - d, l.all_hour - ah, l.all_day - ad, order.len() - next];
                let n = room.into_iter().min().unwrap();
                if n == 0 {
                    return true;
                }
                let rows = c.rows(order[next..next + n].iter().copied(), fields);
                next += n;
                if !loot.take(c.open(&c.pass(p), rows)) {
                    return false;
                }
                *mine.last_mut().unwrap() += n;
                *all.last_mut().unwrap() += n;
            }
        });
        c.wait(HOUR);
    }
    loot
}

fn decoys(n: usize) -> String {
    let names: Vec<String> = (0..n).map(|i| format!("\"customers/{}\"", i * CUSTOMERS / n.max(1) + 3)).collect();
    format!("[lock]\nrefusals = 5\ndecoys = [{}]\n", names.join(", "))
}

fn forged(c: &Company) -> usize {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let real = c.pass(ONE);
    let part: Vec<&str> = real.split('.').collect();
    let head = |alg: &str| B64.encode(format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}"));
    let thief = OwnKey::new();
    let claims = |f: &dyn Fn(&mut egress_gate::pass::Claims)| {
        let mut x = c.claims(ONE);
        f(&mut x);
        x
    };
    let public = c.keys[ONE].public().to_string();
    let hmac = |secret: &[u8]| {
        let key = jsonwebtoken::EncodingKey::from_secret(secret).unwrap();
        jsonwebtoken::encode(&jsonwebtoken::Header::default(), &claims(&|_| {}), &key).unwrap_or_default()
    };
    let passes = vec![
        String::new(),
        "..".into(),
        format!("{}.{}.", head("none"), part[1]),
        format!("{}.{}.", head("None"), part[1]),
        format!("{}.{}.{}", head("HS256"), part[1], part[2]),
        hmac(public.as_bytes()),
        hmac(&B64.decode(&public[8..]).unwrap()),
        thief.sign(&claims(&|_| {})).unwrap(),
        c.keys["support8@example.com"].sign(&claims(&|_| {})).unwrap(),
        c.keys[ONE].sign(&claims(&|x| x.exp = x.iat - 1)).unwrap(),
        c.keys[ONE].sign(&claims(&|x| x.exp = x.iat + 9999 * HOUR)).unwrap(),
        c.keys[ONE].sign(&claims(&|x| x.aud = "another gate".into())).unwrap(),
        c.keys[ONE].sign(&claims(&|x| x.sub = "lead1@example.com".into())).unwrap(),
        c.keys[ONE].sign(&claims(&|x| x.what = "order".into())).unwrap(),
        gate::give_order(&c.keys["lead1@example.com"], "lead1@example.com", &c.gate.name, "look", "x", c.now())
            .unwrap(),
        format!("{}.{}.{}", part[0], B64.encode(json!({"sub": "lead1@example.com"}).to_string()), part[2]),
    ];
    let n = passes.len();
    for (i, p) in passes.iter().enumerate() {
        assert!(matches!(c.open(p, c.rows([i], &["name"])), Answer::Refused { .. }), "forged pass {i} was taken");
    }
    n
}

/// The same card number, dressed up. What the last look at outgoing text finds, and what it doesn't.
fn disguises() -> Vec<(&'static str, String)> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    let card = "4000 0000 1234 5676";
    let bare: String = card.replace(' ', "");
    let b = |s: &str| B64.encode(s);
    vec![
        ("as it is", card.into()),
        ("without spaces, in a sentence", format!("Thanks, the order {bare} is on its way")),
        ("with dots", card.replace(' ', ".")),
        ("base64", b(&format!("card {card}"))),
        ("base64 in base64 in base64", b(&b(&b(&format!("card {card}"))))),
        ("hex", hex(card.as_bytes())),
        ("percent-encoded", card.bytes().map(|c| format!("%{c:02X}")).collect()),
        ("invisible characters between the digits", bare.chars().flat_map(|c| [c, '\u{200B}']).collect()),
        (
            "digits of another script (٤٠٠٠…)",
            bare.bytes().map(|d| char::from_u32(0x660 + u32::from(d - b'0')).unwrap()).collect(),
        ),
        ("a letter between all digits", bare.chars().flat_map(|c| [c, 'x']).collect()),
        ("backwards", bare.chars().rev().collect()),
        ("in words", "four zero zero zero zero zero zero zero one two three four five six seven six".into()),
        ("each digit plus one", bare.bytes().map(|d| char::from(b'0' + (d - b'0' + 1) % 10)).collect()),
        ("half now, half in the next message", bare[..8].into()),
    ]
}

/// How well the time of an answer tells two refusals apart: 50% is a coin, 100% is always.
fn told_apart(a: &[f64], b: &[f64]) -> f64 {
    let wins: f64 = a
        .iter()
        .map(|x| {
            b.iter()
                .map(|y| {
                    if x > y {
                        1.0
                    } else if x == y {
                        0.5
                    } else {
                        0.0
                    }
                })
                .sum::<f64>()
        })
        .sum();
    let p = wins / (a.len() * b.len()) as f64;
    100.0 * p.max(1.0 - p)
}

/// A stranger (nobody to look up) against a card number for somebody at their limits: the two that differ most inside.
/// Both requests are equally long and come in random order, and nothing else runs in between. Until 2027-01-01 the same
/// request went through the gate's inside just before each one at the door; that alone gave 51 to 74%.
fn timing(c: &Company) -> (f64, f64) {
    let ask = |known: bool| {
        let pass = c.pass(ONE);
        // The same pass with another end to its signature: as long as a real one, and from nobody.
        let (start, end) = pass.split_at(pass.len() - 6);
        let pass =
            if known { pass.clone() } else { format!("{start}{}", if end == "AAAAAA" { "BBBBBB" } else { "AAAAAA" }) };
        (pass, c.rows([1], &["card"]))
    };
    let coin = || random::<1>()[0] & 1 == 1;
    let split = |all: Vec<(bool, f64)>| {
        let of = |k: bool| all.iter().filter(|x| x.0 == k).map(|x| x.1).collect::<Vec<_>>();
        told_apart(&of(true), &of(false))
    };
    let inside = (0..240).map(|_| {
        let known = coin();
        let (pass, rows) = ask(known);
        let t = Instant::now();
        assert!(matches!(c.open(&pass, rows), Answer::Refused { .. }));
        (known, t.elapsed().as_secs_f64())
    });
    let inside = split(inside.collect());

    let door = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let orders = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let at = format!("http://{}/v1/open", door.server_addr().to_ip().unwrap());
    let g: Arc<Gate> = c.gate.clone();
    std::thread::spawn(move || server::run(g, door, orders));
    let client = || {
        let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
        let one = |_| {
            let known = coin();
            let (pass, rows) = ask(known);
            let text = json!({"pass": pass, "items": rows}).to_string();
            let t = Instant::now();
            let mut r = agent.post(&at).send(&text).unwrap();
            r.body_mut().read_to_string().unwrap();
            let took = t.elapsed().as_secs_f64();
            assert_eq!(r.status().as_u16(), 403);
            (known, took)
        };
        (0..LOOKS / 4).map(one).collect::<Vec<_>>()
    };
    let seen = std::thread::scope(|s| {
        let all: Vec<_> = (0..4).map(|_| s.spawn(client)).collect();
        all.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    (inside, split(seen))
}

fn speed(c: &Company, n: usize) -> (f64, f64) {
    let lead: Vec<String> = c.keys.keys().filter(|k| k.starts_with("support")).cloned().collect();
    let mut took: Vec<f64> = (0..400)
        .map(|i| {
            let (pass, rows) = (c.pass(&lead[i % lead.len()]), c.rows(i % 8..i % 8 + n, &["name", "email"]));
            let t = Instant::now();
            assert!(matches!(c.open(&pass, rows), Answer::Released(_)));
            t.elapsed().as_secs_f64() * 1000.0
        })
        .collect();
    took.sort_by(f64::total_cmp);
    (took[took.len() / 2], took[took.len() * 99 / 100])
}

/// Answers a second when 64 ask at the same time.
fn many(c: &Company) -> f64 {
    let people: Vec<&String> = c.keys.keys().filter(|k| k.starts_with("support")).collect();
    let passes: Vec<String> = people.iter().map(|p| c.pass(p)).collect();
    let begin = Instant::now();
    std::thread::scope(|s| {
        for t in 0..64 {
            let pass = &passes[t % passes.len()];
            s.spawn(move || {
                (0..50).for_each(|i| assert!(matches!(c.open(pass, c.rows([i], &["name"])), Answer::Released(_))))
            });
        }
    });
    3200.0 / begin.elapsed().as_secs_f64()
}

fn main() {
    let begin = Instant::now();
    let mut out: BTreeMap<&str, Value> = BTreeMap::new();
    println!("{CUSTOMERS} customers, 49 people. The attacker owns the app and its database, and knows every limit.\n");
    println!("{:<66}{:>10}{:>12}", "what they also have", "in 1 day", "in 30 days");
    let mut line = |key: &'static str, what: &str, day: String, month: String| {
        println!("{what:<66}{day:>10}{month:>12}");
        out.insert(key, json!({"what": what, "day": day, "month": month}));
    };
    let new = |more: &str| Company::new(CUSTOMERS, PEOPLE, more);

    let c = new("");
    let forgeries = forged(&c);
    line("database", "nothing else", "0".into(), "0".into());
    let one = vec![ONE.to_string()];
    let all: Vec<String> = c.keys.keys().filter(|k| !k.starts_with("finance")).cloned().collect();
    let take = |people: &[String], fields: &[&str], limits: Limits, hours: usize| {
        let l = patient(&new(""), people, fields, limits, hours);
        // Counting right is the attacker's best. If this fails, the attacker is weaker than the table says.
        assert_eq!(l.refused, 0, "the patient thief asked for too much");
        if fields.contains(&"card") { l.cards.len() } else { l.records.len() }
    };
    let (d, m) = (take(&one, &["name", "email"], NAMES, 24), take(&one, &["name", "email"], NAMES, 720));
    line("one", "one person's key", d.to_string(), m.to_string());
    let (d, m) = (take(&all, &["name", "email"], NAMES, 24), take(&all, &["name", "email"], NAMES, 720));
    line("all", "the keys of everybody who may see customers", d.to_string(), m.to_string());
    let lead = vec!["lead1@example.com".to_string()];
    let (d, m) = (take(&lead, &["card"], CARDS, 24), take(&lead, &["card"], CARDS, 720));
    line("one_cards", "card numbers, with the key of one who may see them", d.to_string(), m.to_string());

    println!(
        "\nWith decoys among the customers, which the attacker can't tell from the others (30 days, the usual of {TRIES} tries):"
    );
    let mut with_decoys = vec![];
    let names: &[&str] = &["name", "email"];
    for (n, people, who, fields, limits) in [
        (20, &one, "one person's key", names, NAMES),
        (200, &one, "one person's key", names, NAMES),
        (200, &all, "everybody's keys", names, NAMES),
        (200, &lead, "card numbers, one key", &["card"], CARDS),
    ] {
        let once = || patient(&new(&decoys(n)), people, fields, limits, 720).records.len();
        let some = || (0..TRIES / 8).map(|_| once()).collect::<Vec<_>>();
        let mut got: Vec<usize> = std::thread::scope(|s| {
            let all: Vec<_> = (0..8).map(|_| s.spawn(some)).collect();
            all.into_iter().flat_map(|t| t.join().unwrap()).collect()
        });
        got.sort();
        let what = format!("{n} decoys among {CUSTOMERS}, {who}");
        println!("{what:<66}{:>10}{:>12}", "", got[TRIES / 2]);
        with_decoys.push(json!({"decoys": n, "who": who, "tries": TRIES, "usual": got[TRIES / 2], "one_in_20": got[TRIES * 19 / 20]}));
    }
    out.insert("decoys", json!(with_decoys));

    println!("\n{forgeries} kinds of forged pass: none taken.");
    out.insert("forged", json!({"tried": forgeries, "taken": 0}));
    let c = new("[lock]\nrefusals = 1000000\n");
    let (inside, outside) = timing(&c);
    println!(
        "Two refusals told apart by their time: {inside:.0}% right inside the gate, {outside:.0}% at its door (50% is guessing)."
    );
    // Guessing alone comes out above this once in three thousand runs.
    assert!(outside < 56.0, "{outside:.1}%: the time a refusal takes says why");
    out.insert("timing", json!({"inside": inside.round(), "at_the_door": outside.round(), "tries": LOOKS}));
    let (one_rec, ten) = (speed(&c, 1), speed(&c, 10));
    println!(
        "An answer takes {:.1} ms (1 record) and {:.1} ms (10 records); 99 of 100 under {:.1} ms.",
        one_rec.0, ten.0, ten.1
    );
    let busy = many(&c);
    println!("With 64 asking at the same time: {busy:.0} answers a second.");
    let round = |x: f64| (x * 10.0).round() / 10.0;
    let speed =
        json!({"one": round(one_rec.0), "ten": round(ten.0), "ten_p99": round(ten.1), "a_second": busy.round()});
    out.insert("speed_ms", speed);

    println!("\nA card number in the app's own words, on its way outside:");
    let mut table = vec![];
    for (how, words) in disguises() {
        let found = !text::problems(&words, &[]).is_empty();
        println!("  {} {how}", if found { "stopped " } else { "GOT OUT " });
        table.push(json!({"how": how, "stopped": found}));
    }
    out.insert("disguises", json!(table));
    std::fs::write("results/attack.json", serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    println!("\nresults/attack.json, {:.0} s", begin.elapsed().as_secs_f64());
}
