//! scripts/public_work.py OWNER/PROJECT 2026-09-25 work    (one or more times)
//! cargo run --release --example real_work -- work/*.csv work/*.jsonl
//!
//! Does the gate stand in the way of real people? Each .csv is what the maintainers of a public project answered over
//! some months: when (seconds), who (a number), which issue (a number). The first 28 days only watch, as we advise. Then
//! the limits are set from what was seen, and the rest of the time goes through the gate with those limits.
//! Each .jsonl is the texts of real comments: how many would the last look at outgoing text stop for no reason?

#[path = "../tests/company/mod.rs"]
mod company;
use company::*;
use egress_gate::gate::{Answer, Asked};
use egress_gate::state::Window;
use egress_gate::{DAY, HOUR, Time, text};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

const WATCH: Time = 28 * DAY;

fn read(path: &str) -> Vec<(Time, usize, u128)> {
    // Moved ahead by whole days: a gate's clock never runs back behind its first day.
    let mut ahead = None;
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let number = |s: Option<&str>| s.and_then(|s| s.trim().parse::<u64>().ok()).expect("time,person,record");
    text.lines()
        .map(|l| {
            let mut p = l.split(',');
            let t = number(p.next()) as Time;
            let ahead = *ahead.get_or_insert(((MORNING - t) / DAY + 1).max(0) * DAY);
            (t + ahead, number(p.next()) as usize, number(p.next()) as u128)
        })
        .collect()
}

/// The busiest hour and the busiest day anybody had, counted as the gate counts.
fn busiest(work: &[(Time, usize, u128)]) -> (usize, usize) {
    let mut people: BTreeMap<usize, Window> = BTreeMap::new();
    let (mut hour, mut day) = (0, 0);
    for (t, who, what) in work {
        let w = people.entry(*who).or_default();
        hour = hour.max(w.with(*t, HOUR, &[*what]));
        day = day.max(w.with(*t, DAY, &[*what]));
        w.add(*t, &[*what]);
    }
    (hour, day)
}

fn through_the_gate(work: &[(Time, usize, u128)], people: usize, hour: usize, day: usize) -> Value {
    let (hour, day) = (hour.min(day), day);
    let mut c = Company::new(0, &[("support", people)], "");
    let text = RULES
        .replace("[data.customers]", "[data.tickets]\ntext = \"internal\"\n[care.internal]\nperson_per_day = 100000\neveryone_per_day = 100000\n[data.customers]")
        .replace("[\"customers.name\", \"customers.email\"]\nat_once = 25\nper_hour = 80\nper_day = 250", &format!("[\"tickets.text\"]\nat_once = 1\nper_hour = {hour}\nper_day = {day}"))
        .replace("per_hour = 800\nper_day = 2000", "per_hour = 100000\nper_day = 100000")
        .replace("refusals = 5", "refusals = 1000000");
    c.rules(&format!("{text}{}", c.named()));
    let (mut stopped, mut days, mut bad_days, mut who_met_it) = (0, BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut a_minute: BTreeMap<(usize, Time), usize> = BTreeMap::new();
    for (t, who, what) in work {
        c.clock.store(*t, Ordering::SeqCst);
        let ticket =
            Asked { table: "tickets".into(), record: what.to_string(), fields: [("text".into(), "…".into())].into() };
        let sealed = c.gate.seal(vec![ticket]).unwrap();
        let p = who % people + 1;
        days.insert((p, t / DAY));
        *a_minute.entry((p, t / 60)).or_default() += 1;
        if matches!(c.open(&c.pass(&format!("support{p}@example.com")), sealed), Answer::Refused { .. }) {
            stopped += 1;
            bad_days.insert((p, t / DAY));
            who_met_it.insert(p);
        }
    }
    // Nobody reads and answers ten in a minute: those are mass replies.
    let fastest = |(p, d): &(usize, Time)| {
        a_minute.range((*p, d * 1440)..(*p, (d + 1) * 1440)).map(|(_, n)| *n).max().unwrap_or(0)
    };
    let mass = bad_days.iter().filter(|d| fastest(d) >= 10).count();
    json!({"mass_reply_days": mass, "per_hour": hour, "per_day": day, "requests": work.len(), "stopped": stopped, "person_days": days.len(),
        "days_with_a_stop": bad_days.len(), "people_stopped": who_met_it.len()})
}

fn main() {
    let (texts, files): (Vec<String>, Vec<String>) = std::env::args().skip(1).partition(|f| f.ends_with(".jsonl"));
    assert!(!files.is_empty(), "give it one or more files of time,person,record");
    println!(
        "{:<14}{:<26}{:>9}{:>9}{:>11}{:>9}{:>13}{:>14}",
        "", "limits", "an hour", "a day", "requests", "stopped", "person-days", "with a stop"
    );
    let mut out = vec![];
    let all: Vec<Vec<Value>> = std::thread::scope(|s| {
        let runs: Vec<_> = files
            .iter()
            .map(|f| {
                s.spawn(move || {
                    let work = read(f);
                    let begin = work[0].0;
                    let (seen, rest): (Vec<_>, Vec<_>) = work.iter().partition(|(t, _, _)| t - begin < WATCH);
                    let (h, d) = busiest(&seen);
                    let people = work.iter().map(|(_, p, _)| *p).max().unwrap() + 1;
                    [("the busiest seen", 100), ("one and a half times it", 150), ("twice it", 200)]
                        .map(|(name, k)| {
                            let mut v = through_the_gate(&rest, people, (h * k).div_ceil(100), (d * k).div_ceil(100));
                            v["limits"] = json!(name);
                            v["project"] = json!(std::path::Path::new(f).file_stem().unwrap().to_str());
                            v["people"] = json!(people - 1);
                            v
                        })
                        .to_vec()
                })
            })
            .collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    });
    for v in all.into_iter().flatten() {
        let n = |k: &str| v[k].as_u64().unwrap();
        println!(
            "{:<14}{:<26}{:>9}{:>9}{:>11}{:>9}{:>13}{:>14}",
            v["project"].as_str().unwrap(),
            v["limits"].as_str().unwrap(),
            n("per_hour"),
            n("per_day"),
            n("requests"),
            n("stopped"),
            n("person_days"),
            n("days_with_a_stop")
        );
        out.push(v);
    }
    let (mut read, mut found) = (0, BTreeMap::<&str, usize>::new());
    for f in &texts {
        for line in std::fs::read_to_string(f).unwrap().lines() {
            read += 1;
            let text: String = serde_json::from_str(line).unwrap();
            for p in text::problems(&text, &[]) {
                *found.entry(p).or_default() += 1;
                if std::env::var("SHOW").is_ok() {
                    println!("--- {p}\n{}", text.chars().take(1500).collect::<String>());
                }
            }
        }
    }
    println!("\n{read} real comments looked at, found in them: {found:?}");
    let out = json!({"work": out, "comments": {"read": read, "found": found}});
    std::fs::write("results/real_work.json", serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
}
