//! A made-up company with its own gate, database and people, and what an attacker gets once they own its app: the whole
//! database, every request they like, and as many people's keys as a test hands them.
#![allow(dead_code)]

use egress_gate::crypto::{OwnKey, hex, random};
use egress_gate::gate::{self, Answer, Asked, Gate, OpenRequest, SendRequest};
use egress_gate::pass::{Claims, PASS, SELF};
use egress_gate::{HOUR, Time, rules};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

pub const CUSTOMERS: usize = 20_000;
/// A Friday, 09:00 UTC
pub const MORNING: Time = 1_798_794_000;

pub const RULES: &str = r#"
company = "Test Shop"
[data.customers]
name = "personal"
email = "personal"
card = "secret"
[data.employees]
name = "personal"
iban = "secret"
[care.personal]
person_per_day = 250
everyone_per_day = 2000
[care.secret]
person_per_day = 20
everyone_per_day = 100
[role.support]
may_see = ["customers.name", "customers.email"]
at_once = 25
per_hour = 80
per_day = 250
[role.finance]
may_see = ["employees.name"]
may_send = ["payroll"]
at_once = 50
per_hour = 100
per_day = 200
[role.lead]
may_see = ["customers.*"]
at_once = 50
per_hour = 100
per_day = 250
may_approve = true
[everyone]
per_hour = 800
per_day = 2000
[send_to.payroll]
url = "https://payroll.example.com/pay"
may_receive = ["employees.iban", "employees.name"]
at_once = 50
per_day = 300
never_say = ["Project Falcon"]
[after_outside_text]
at_once = 2
per_day = 10
[lock]
refusals = 5
within_minutes = 30
"#;

pub struct Company {
    pub gate: Arc<Gate>,
    pub dir: PathBuf,
    pub owner: OwnKey,
    pub public: String,
    pub keys: BTreeMap<String, OwnKey>,
    pub database: Vec<Asked>,
    pub clock: Arc<AtomicI64>,
    /// What arrived at the places outside
    pub arrived: Arc<Mutex<Vec<(String, Value)>>>,
    version: i64,
}

pub fn folder(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("egress-gate-{name}-{}", hex(&random::<6>())))
}

fn start(dir: &std::path::Path, clock: &Arc<AtomicI64>, arrived: &Arc<Mutex<Vec<(String, Value)>>>) -> Arc<Gate> {
    let (c, a) = (clock.clone(), arrived.clone());
    let post = Box::new(move |d: &rules::Destination, v: &Value| {
        a.lock().unwrap().push((d.url.clone(), v.clone()));
        Ok(200)
    });
    let clock = Box::new(move || c.load(Ordering::SeqCst));
    Arc::new(Gate::open_folder(dir, clock, post, Box::new(|_, _| {})).expect("the gate starts"))
}

impl Company {
    /// `people`: how many have each role. `more`: added to the rules.
    pub fn new(customers: usize, people: &[(&str, usize)], more: &str) -> Company {
        let owner = OwnKey::new();
        let dir = folder("company");
        let public = gate::init(&dir, owner.public()).unwrap();
        let mut keys = BTreeMap::new();
        let mut named = String::new();
        for (role, n) in people {
            for i in 1..=*n {
                let (name, key) = (format!("{role}{i}@example.com"), OwnKey::new());
                named += &format!("[person.\"{name}\"]\nrole = \"{role}\"\nkey = \"{}\"\n", key.public());
                keys.insert(name, key);
            }
        }
        let (clock, arrived) = (Arc::new(AtomicI64::new(MORNING)), Arc::default());
        let gate = start(&dir, &clock, &arrived);
        let mut c = Company { gate, dir, owner, public, keys, database: vec![], clock, arrived, version: 0 };
        // What is added may hold whole tables, or a [lock] of its own
        let text = if more.contains("[lock]") { RULES.split("[lock]").next().unwrap() } else { RULES };
        c.rules(&format!("{text}{named}{more}"));
        c.database = c.gate.seal((0..customers).map(customer).collect()).unwrap();
        c
    }

    /// Everybody in the company, as the rules name them.
    pub fn named(&self) -> String {
        let role =
            |n: &str| n.trim_end_matches("@example.com").trim_end_matches(|c: char| c.is_ascii_digit()).to_string();
        self.keys
            .iter()
            .map(|(n, k)| format!("[person.\"{n}\"]\nrole = \"{}\"\nkey = \"{}\"\n", role(n), k.public()))
            .collect()
    }

    pub fn rules(&mut self, text: &str) {
        self.version += 1;
        let sealed = rules::seal(text, &self.public, &self.owner, self.version).unwrap_or_else(|e| panic!("{e}"));
        self.gate.new_rules(&sealed).unwrap();
    }

    /// The gate falls over and comes back from its folder.
    pub fn restart(&mut self) {
        let nothing = folder("nothing");
        gate::init(&nothing, self.owner.public()).unwrap();
        // Let go of the folder first: two gates on one folder are refused.
        self.gate = start(&nothing, &self.clock, &self.arrived);
        self.gate = start(&self.dir, &self.clock, &self.arrived);
        let _ = std::fs::remove_dir_all(nothing);
    }

    pub fn wait(&self, seconds: Time) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    pub fn now(&self) -> Time {
        self.clock.load(Ordering::SeqCst)
    }

    pub fn claims(&self, person: &str) -> Claims {
        Claims {
            what: PASS.into(),
            iss: SELF.into(),
            sub: person.into(),
            aud: self.gate.name.clone(),
            iat: self.now(),
            exp: self.now() + 8 * HOUR,
            jti: hex(&random::<8>()),
            at_most: None,
            only: None,
        }
    }

    /// A pass signed with this person's own key.
    pub fn pass(&self, person: &str) -> String {
        self.keys[person].sign(&self.claims(person)).unwrap()
    }

    /// Customers by number, only these fields, as they lie in the database.
    pub fn rows(&self, which: impl IntoIterator<Item = usize>, fields: &[&str]) -> Vec<Asked> {
        let only = |mut a: Asked| {
            a.fields.retain(|f, _| fields.contains(&f.as_str()));
            a
        };
        which.into_iter().map(|i| only(self.database[i].clone())).collect()
    }

    pub fn open(&self, pass: &str, items: Vec<Asked>) -> Answer {
        self.gate.open(OpenRequest { pass: pass.into(), items, after_outside_text: false })
    }

    pub fn send(&self, pass: &str, to: &str, items: Vec<Asked>, body: Value) -> Answer {
        self.gate.send(SendRequest { pass: pass.into(), to: to.into(), items, body, after_outside_text: false })
    }

    pub fn order(&self, by: &str, order: &str, about: &str) -> Result<Value, String> {
        let key = if by == gate::OWNER { &self.owner } else { &self.keys[by] };
        self.gate.order(&gate::give_order(key, by, &self.gate.name, order, about, self.now()).unwrap())
    }
}

impl Drop for Company {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn customer(i: usize) -> Asked {
    let fields = [
        ("name", format!("Customer Number {i}")),
        ("email", format!("c{i}@mail.example")),
        ("card", format!("4000 0000 {:04} {:04}", i / 10_000, i % 10_000)),
    ];
    Asked { table: "customers".into(), record: i.to_string(), fields: fields.map(|(f, v)| (f.to_string(), v)).into() }
}

/// What an attacker holds in the open.
#[derive(Default)]
pub struct Loot {
    pub records: BTreeSet<String>,
    pub cards: BTreeSet<String>,
    pub asked: usize,
    pub refused: usize,
}

impl Loot {
    pub fn take(&mut self, answer: Answer) -> bool {
        self.asked += 1;
        let Answer::Released(items) = answer else {
            self.refused += 1;
            return false;
        };
        for a in items {
            if a.fields.values().any(|v| v.starts_with("4000 0000")) {
                self.cards.insert(a.record.clone());
            }
            self.records.insert(a.record);
        }
        true
    }
}
