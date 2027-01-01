//! The company's own rules: one file it writes itself, and the only thing that decides.
//!
//! A word the gate doesn't know is an error, and so is a role without limits: a rule with a typing mistake must never
//! quietly become an open door.

use crate::crypto::{self, PublicKey, Result};
use crate::{DAY, Time};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub company: String,
    /// Lets everything through and only writes down what the rules would have stopped. For the first days.
    #[serde(default)]
    pub watch_only: bool,
    /// table → field → how careful to be with it (a word of the company's own, see `care`)
    pub data: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub care: BTreeMap<String, Care>,
    #[serde(default)]
    pub role: BTreeMap<String, Role>,
    #[serde(default)]
    pub person: BTreeMap<String, Person>,
    #[serde(default)]
    pub sign_in: Option<SignIn>,
    pub everyone: Everyone,
    #[serde(default)]
    pub send_to: BTreeMap<String, Destination>,
    /// For a request made after an AI agent read something from outside (a web page, a mail, a file).
    #[serde(default)]
    pub after_outside_text: OutsideText,
    #[serde(default)]
    pub lock: Lock,
    #[serde(default)]
    pub alerts: Option<Alerts>,
}

/// Limits for one kind of data, on top of the role's.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Care {
    pub person_per_day: usize,
    pub everyone_per_day: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    /// "customers.name", or "customers.*" for every field of a table
    #[serde(default)]
    pub may_see: Vec<String>,
    #[serde(default)]
    pub may_send: Vec<String>,
    /// Records, each counted once: in one request, in any 60 minutes, in any 24 hours.
    pub at_once: usize,
    pub per_hour: usize,
    pub per_day: usize,
    /// "07:00-19:00", in UTC. May run over midnight.
    #[serde(default)]
    pub hours_utc: Option<String>,
    /// May say yes to another person's request that was only too big.
    #[serde(default)]
    pub may_approve: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Person {
    pub role: String,
    /// The public half of this person's own key. Without it they come through the company's sign-in.
    #[serde(default)]
    pub key: Option<String>,
}

/// The company's own sign-in (Google, Microsoft, Okta, …): it vouches for people with a signed token.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    pub issuer: String,
    pub audience: String,
    /// Where the sign-in publishes its keys (its "jwks_uri"). Most change them every few weeks, so the gate looks often.
    #[serde(default)]
    pub keys_url: Option<String>,
    /// Or the keys themselves, where they never change
    #[serde(default)]
    pub keys: Vec<String>,
    /// What in the token says who it is. Microsoft doesn't check the "email" in its tokens: take "oid" there.
    #[serde(default = "email")]
    pub person_claim: String,
    #[serde(default)]
    pub role_claim: Option<String>,
    /// What the sign-in calls a group → the role here
    #[serde(default)]
    pub roles: BTreeMap<String, String>,
}
fn email() -> String {
    "email".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Everyone {
    pub per_hour: usize,
    pub per_day: usize,
}

/// A place outside the company. The gate sends there itself, so the app never holds the values, and can't choose the address.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub url: String,
    #[serde(default)]
    pub may_receive: Vec<String>,
    pub at_once: usize,
    pub per_day: usize,
    /// The app's own words around the values, in bytes: one message, and all of any 24 hours.
    #[serde(default = "text_at_once")]
    pub text_at_once: usize,
    #[serde(default = "text_per_day")]
    pub text_per_day: usize,
    /// Words that must never go out to this place.
    #[serde(default)]
    pub never_say: Vec<String>,
    /// Sent along as "Authorization: Bearer …"
    #[serde(default)]
    pub token: Option<String>,
}
fn text_at_once() -> usize {
    4 * 1024
}
fn text_per_day() -> usize {
    64 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutsideText {
    pub at_once: usize,
    pub per_day: usize,
    #[serde(default)]
    pub may_send: bool,
}
impl Default for OutsideText {
    fn default() -> Self {
        OutsideText { at_once: 1, per_day: 5, may_send: false }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lock {
    /// This many refusals in this many minutes lock the person out until somebody unlocks them.
    #[serde(default = "refusals")]
    pub refusals: usize,
    #[serde(default = "within")]
    pub within_minutes: i64,
    /// Made-up records ("customers/90017") nobody has a reason to open. Asking for one locks at once.
    #[serde(default)]
    pub decoys: Vec<String>,
    /// The longest a pass may live. A stolen one is worth something only until then.
    #[serde(default = "pass_hours")]
    pub pass_hours: i64,
}
fn refusals() -> usize {
    5
}
fn within() -> i64 {
    30
}
fn pass_hours() -> i64 {
    12
}
impl Default for Lock {
    fn default() -> Self {
        Lock { refusals: refusals(), within_minutes: within(), decoys: vec![], pass_hours: pass_hours() }
    }
}

/// Where the gate tells about refusals and locks. Record names and values are never in it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alerts {
    pub url: String,
    #[serde(default)]
    pub token: Option<String>,
}

/// Names of tables and fields: short, small letters, nothing that reads two ways.
pub fn is_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The name of one record, as the app's database has it.
pub fn is_record(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:@+".contains(&b))
}

fn minutes(hhmm: &str) -> Option<i64> {
    let (h, m) = hhmm.trim().split_once(':')?;
    let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
    ((0..=24).contains(&h) && (0..60).contains(&m) && h * 60 + m <= 24 * 60).then_some(h * 60 + m)
}

fn span(hours: &str) -> Option<(i64, i64)> {
    let (a, b) = hours.split_once('-')?;
    Some((minutes(a)?, minutes(b)?)).filter(|(a, b)| a != b)
}

fn lists(list: &[String], table: &str, field: &str) -> bool {
    list.iter().any(|x| x.split_once('.').is_some_and(|(t, f)| t == table && (f == field || f == "*")))
}

fn safe_address(url: &str) -> bool {
    let local = ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"];
    (url.starts_with("https://") && url.len() > 8) || local.iter().any(|l| url.starts_with(l))
}

impl Role {
    pub fn sees(&self, table: &str, field: &str) -> bool {
        lists(&self.may_see, table, field)
    }
    pub fn at_work(&self, now: Time) -> bool {
        let Some((from, to)) = self.hours_utc.as_deref().and_then(span) else { return true };
        let m = now.rem_euclid(DAY) / 60;
        if from < to { (from..to).contains(&m) } else { m >= from || m < to }
    }
}
impl Destination {
    pub fn receives(&self, table: &str, field: &str) -> bool {
        lists(&self.may_receive, table, field)
    }
}

impl Rules {
    pub fn read(text: &str) -> Result<Rules> {
        let rules: Rules = toml::from_str(text).map_err(|e| e.to_string())?;
        let wrong = rules.mistakes();
        if wrong.is_empty() { Ok(rules) } else { Err(wrong.join("\n")) }
    }

    /// Everything that doesn't fit together, all at once.
    fn mistakes(&self) -> Vec<String> {
        let mut wrong = Vec::new();
        let mut say = |bad: bool, what: String| {
            if bad {
                wrong.push(what);
            }
        };
        let known = |x: &String| {
            x.split_once('.').is_some_and(|(t, f)| self.data.get(t).is_some_and(|d| f == "*" || d.contains_key(f)))
        };
        say(self.data.is_empty(), "[data] names no table: there is nothing to protect".into());
        for (t, fields) in &self.data {
            say(!is_name(t), format!("table \"{t}\": use small letters, digits and _"));
            say(fields.is_empty(), format!("table \"{t}\" has no fields"));
            for (f, care) in fields {
                say(!is_name(f), format!("field \"{t}.{f}\": use small letters, digits and _"));
                say(!self.care.contains_key(care), format!("{t}.{f} is \"{care}\", but there is no [care.{care}]"));
            }
        }
        for (name, r) in &self.role {
            for x in r.may_see.iter().filter(|x| !known(x)) {
                say(true, format!("role {name} may see \"{x}\", which isn't in [data]"));
            }
            for x in r.may_send.iter().filter(|x| !self.send_to.contains_key(*x)) {
                say(true, format!("role {name} may send to \"{x}\", but there is no [send_to.{x}]"));
            }
            say(
                !(r.at_once <= r.per_hour && r.per_hour <= r.per_day),
                format!("role {name}: at_once may not be more than per_hour, nor per_hour more than per_day"),
            );
            let hours = r.hours_utc.as_deref();
            say(hours.is_some_and(|h| span(h).is_none()), format!("role {name}: hours_utc reads like \"07:00-19:00\""));
        }
        say(
            self.person.contains_key(crate::gate::OWNER),
            "\"owner\" is the owner of the rules: nobody else's name".into(),
        );
        for (name, p) in &self.person {
            say(!self.role.contains_key(&p.role), format!("{name} has the role \"{}\", which doesn't exist", p.role));
            if let Some(Err(e)) = p.key.as_deref().map(PublicKey::read) {
                say(true, format!("{name}: {e}"));
            }
            let approves = self.role.get(&p.role).is_some_and(|r| r.may_approve);
            say(
                approves && p.key.is_none(),
                format!("{name} may approve, so they need a key of their own: the app sees everybody's sign-in"),
            );
        }
        if let Some(s) = &self.sign_in {
            say(
                s.keys.is_empty() == s.keys_url.is_none(),
                "[sign_in] needs keys_url, or keys: without them nobody could prove who they are".into(),
            );
            say(
                s.keys_url.as_deref().is_some_and(|u| !safe_address(u)),
                "[sign_in] keys_url starts with https://".into(),
            );
            for e in s.keys.iter().filter_map(|k| PublicKey::read(k).err()) {
                say(true, format!("[sign_in] {e}"));
            }
            for (group, role) in s.roles.iter().filter(|(_, r)| !self.role.contains_key(*r)) {
                say(true, format!("[sign_in] \"{group}\" becomes \"{role}\", which isn't a role"));
            }
            say(
                s.role_claim.is_some() == s.roles.is_empty(),
                "[sign_in] role_claim and [sign_in.roles] belong together".into(),
            );
        }
        for (name, d) in &self.send_to {
            say(!safe_address(&d.url), format!("send_to.{name}: the address must start with https://"));
            for x in d.may_receive.iter().filter(|x| !known(x)) {
                say(true, format!("send_to.{name} may receive \"{x}\", which isn't in [data]"));
            }
            say(d.at_once > d.per_day, format!("send_to.{name}: at_once may not be more than per_day"));
        }
        if let Some(a) = &self.alerts {
            say(!safe_address(&a.url), "[alerts] the address must start with https://".into());
        }
        for d in &self.lock.decoys {
            let ok = d.split_once('/').is_some_and(|(t, r)| self.data.contains_key(t) && is_record(r));
            say(!ok, format!("decoy \"{d}\" reads like \"customers/90017\", with a table of [data]"));
        }
        say(self.lock.refusals == 0, "[lock] refusals must be 1 or more".into());
        say(self.lock.within_minutes < 1, "[lock] within_minutes must be 1 or more".into());
        say(!(1..=24).contains(&self.lock.pass_hours), "[lock] pass_hours is between 1 and 24".into());
        say(self.everyone.per_hour > self.everyone.per_day, "[everyone] per_hour may not be more than per_day".into());
        wrong
    }

    pub fn care_of(&self, table: &str, field: &str) -> Option<&str> {
        self.data.get(table)?.get(field).map(String::as_str)
    }

    pub fn is_decoy(&self, table: &str, record: &str) -> bool {
        self.lock.decoys.iter().any(|d| d.split_once('/') == Some((table, record)))
    }

    /// The rules in plain words, and what they are worth on the worst day. For the owner, before they sign.
    pub fn explain(&self) -> String {
        let mut out =
            vec![format!("{} protects {}.", self.company, self.data.keys().cloned().collect::<Vec<_>>().join(", "))];
        if self.watch_only {
            out.push(
                "WATCH ONLY: nothing is stopped yet. The gate writes down what these rules would have stopped;".into(),
            );
            out.push("everything below holds only once watch_only is gone.".into());
        }
        for (name, r) in &self.role {
            out.push(format!("\n{name}"));
            if !r.may_see.is_empty() {
                out.push(format!("  sees      {}", r.may_see.join(", ")));
                out.push(format!(
                    "  at most   {} records at once, {} an hour, {} a day",
                    r.at_once, r.per_hour, r.per_day
                ));
            }
            if !r.may_send.is_empty() {
                out.push(format!("  sends to  {} (without seeing the values)", r.may_send.join(", ")));
            }
            if let Some(h) = &r.hours_utc {
                out.push(format!("  only      {h} UTC"));
            }
            if r.may_approve {
                out.push("  approves  other people's requests that were only too big".into());
            }
        }
        out.push("\nThe worst day: somebody has taken over the whole app, and steals one person's sign-in.".into());
        for (name, r) in self.role.iter().filter(|(_, r)| !r.may_see.is_empty()) {
            out.push(format!("  {name}: at most {} records in 24 hours", r.per_day.min(self.everyone.per_day)));
        }
        out.push(format!(
            "  Everybody's sign-in stolen at once: at most {} records in 24 hours",
            self.everyone.per_day
        ));
        let (n, m) = (self.lock.refusals, self.lock.within_minutes);
        out.push(format!("  {n} refused requests within {m} minutes lock the person out."));
        if self.lock.decoys.is_empty() {
            out.push("  No decoys yet: a few made-up records in [lock] would lock a thief out on touch.".into());
        }
        out.join("\n")
    }
}

/// What the owner signs: the text, and a number that only goes up, so older rules can't be brought back.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct SignedRules {
    pub what: String,
    pub aud: String,
    pub version: i64,
    pub text: String,
}

/// Checks, signs and encrypts the rules for one gate. The result may lie anywhere.
pub fn seal(text: &str, gate_public: &str, owner: &crypto::OwnKey, version: i64) -> Result<String> {
    Rules::read(text)?;
    let signed = owner.sign(&SignedRules {
        what: "rules".into(),
        aud: crypto::gate_name(gate_public),
        version,
        text: text.into(),
    })?;
    crypto::seal_to_gate(gate_public, signed.as_bytes())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const SAMPLE: &str = include_str!("../rules.example.toml");

    #[test]
    fn the_example_reads_and_explains_itself() {
        let r = Rules::read(SAMPLE).unwrap();
        let said = r.explain();
        for part in ["support", "at most 250 records in 24 hours", "Everybody's sign-in stolen at once: at most 2000"] {
            assert!(said.contains(part), "{said}");
        }
    }

    #[test]
    fn a_typing_mistake_is_never_an_open_door() {
        let swap = |a: &str, b: &str| {
            assert!(SAMPLE.contains(a), "{a}");
            Rules::read(&SAMPLE.replacen(a, b, 1)).err()
        };
        for (a, b, says) in [
            ("80\nper_day = 250", "80\nper_dya = 250", "per_dya"),
            ("80\nper_day = 250", "80\n", "per_day"),
            ("80\nper_day = 250", "80\nper_day = 10", "per_hour more than per_day"),
            ("\"customers.name\"", "\"customer.name\"", "isn't in [data]"),
            ("role = \"support\"", "role = \"suport\"", "doesn't exist"),
            ("https://", "http://", "https://"),
            ("card = \"secret\"", "card = \"secrt\"", "no [care.secrt]"),
            ("[everyone]", "[everyon]", "everyon"),
            ("customers/90017", "customers 90017", "decoy"),
            ("hours_utc = \"07:00-19:00\"", "hours_utc = \"7-19\"", "hours_utc"),
        ] {
            let e = swap(a, b).unwrap_or_else(|| panic!("{b} was taken"));
            assert!(e.contains(says), "{b}: {e}");
        }
    }

    #[test]
    fn hours_may_run_over_midnight() {
        let mut r = Rules::read(SAMPLE).unwrap().role["support"].clone();
        let at = |h: i64, m: i64| 1_800_000_000 / DAY * DAY + h * 3600 + m * 60;
        assert!(r.at_work(at(7, 0)) && r.at_work(at(18, 59)) && !r.at_work(at(19, 0)) && !r.at_work(at(3, 0)));
        r.hours_utc = Some("22:00-06:00".into());
        assert!(r.at_work(at(23, 0)) && r.at_work(at(5, 59)) && !r.at_work(at(6, 0)) && !r.at_work(at(12, 0)));
    }
}
