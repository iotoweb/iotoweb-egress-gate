//! The decision. Everything asked for is opened first, inside the gate, and judged by what it turned out to be: the
//! table, the record and the field are sealed into each value, so an app can't call a card number a name. Every
//! refusal is the same: one word and a reference, whatever the reason.

use crate::crypto::{self, GateKeys, OwnKey, PublicKey, Result};
use crate::journal::Journal;
use crate::pass::{self, Who};
use crate::rules::{self, Destination, Rules, SignedRules};
use crate::state::{APPROVAL, Event, Item, Of, State, ids};
use crate::{DAY, HOUR, Time, text, when};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use zeroize::Zeroizing;

/// The most records one request may name. The rules' own limits are far below it.
const MOST_ITEMS: usize = 5000;
/// In front of which decoy it was. That is for the gate's own log: an alert says only that it was one.
pub const DECOY: &str = "asked for the decoy ";
/// Refusals of people nobody knows, or who are locked out, that are written down in a minute. The rest is counted:
/// whoever can send nonsense must not be able to fill the disk.
const LISTED_A_MINUTE: u32 = 60;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    pub table: String,
    pub record: String,
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    pub pass: String,
    pub items: Vec<Asked>,
    /// The agent asking has read something from outside. Saying so can only make the answer stricter.
    #[serde(default)]
    pub after_outside_text: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendRequest {
    pub pass: String,
    pub to: String,
    pub items: Vec<Asked>,
    /// What to send. "{{employees/7/iban}}" inside a text is where the gate puts a value.
    pub body: Value,
    #[serde(default)]
    pub after_outside_text: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Released(Vec<Asked>),
    /// Handed over; what the other side answered, as a number
    Sent(u16),
    /// Always the same words. The reference finds the reason in the journal, for those who may read it.
    Refused {
        reference: String,
    },
}

/// What a request asks for, after the gate looked at it itself.
struct Case {
    /// The rules in force when it was asked. They decide, whatever arrives meanwhile.
    rules: Arc<Rules>,
    who: Option<Who>,
    items: Vec<Item>,
    all_opened: bool,
    to: Option<String>,
    words: String,
    words_bytes: usize,
    outside: bool,
    body: Value,
}

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    /// No rule can allow it, not even while the rules only watch
    Impossible,
    Rule,
    /// Only too much for one person: a second one may say yes
    TooBig,
    Decoy,
}

struct Inner {
    rules: Option<Arc<Rules>>,
    state: State,
    journal: Journal,
    minute: Time,
    listed: u32,
    not_listed: u64,
}

pub type Clock = Box<dyn Fn() -> Time + Send + Sync>;
pub type Post = Box<dyn Fn(&Destination, &Value) -> Result<u16> + Send + Sync>;
pub type Tell = Box<dyn Fn(&Rules, &Event) + Send + Sync>;

pub struct Gate {
    pub name: String,
    dir: PathBuf,
    keys: GateKeys,
    owner: PublicKey,
    inner: Mutex<Inner>,
    /// The keys the company's sign-in publishes at the moment
    sign_in: Mutex<Arc<Vec<PublicKey>>>,
    /// How long the journal is with its last whole line
    written: AtomicU64,
    disk: Mutex<Disk>,
    clock: Clock,
    post: Post,
    tell: Tell,
}

/// How much of the journal is surely on the disk. Requests that come while it is busy share the next write: one at a
/// time, each would wait for all before it.
struct Disk {
    file: std::fs::File,
    safe: u64,
    broken: bool,
}

/// What somebody who may approve signs. It is good for minutes, and once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Order {
    /// Always "order"
    pub what: String,
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: Time,
    pub exp: Time,
    pub jti: String,
    /// "look", "approve" or "unlock"
    pub order: String,
    /// The reference, or the person
    pub about: String,
}
const ORDER: &str = "order";
const ORDER_LIVES: Time = 600;
pub const OWNER: &str = "owner";

/// The gate's keys, from the file with its one secret.
pub fn read_key(path: &Path) -> Result<GateKeys> {
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(path).map_err(fail)?.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{}: others on this computer can read it. chmod 600 it, and think about who did",
                path.display()
            ));
        }
    }
    let raw = Zeroizing::new(std::fs::read(path).map_err(fail)?);
    let secret: Zeroizing<[u8; 32]> =
        Zeroizing::new(raw.as_slice().try_into().map_err(|_| format!("{}: not a gate's key", path.display()))?);
    Ok(GateKeys::from_secret(&secret))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Makes a new gate: its key, whose rules it obeys, and an empty journal. Gives the public key to encrypt rules to.
pub fn init(dir: &Path, owner_public: &str) -> Result<String> {
    PublicKey::read(owner_public)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let secret = Zeroizing::new(crypto::random::<32>());
    write_private(&dir.join("gate.key"), secret.as_slice())?;
    write_private(&dir.join("owner.pub"), owner_public.trim().as_bytes())?;
    let keys = GateKeys::from_secret(&secret);
    write_public(dir, &keys)?;
    Journal::open(&dir.join("journal"), &keys, |_| {})?.write(&keys, &[Event::Started { at: wall() }])?;
    Ok(keys.public())
}

/// The public key as a file: with its post-quantum half it is 1,600 characters, too long to copy by hand.
fn write_public(dir: &Path, keys: &GateKeys) -> Result<()> {
    let (path, public) = (dir.join("gate.pub"), keys.public() + "\n");
    if std::fs::read_to_string(&path).is_ok_and(|now| now == public) {
        return Ok(());
    }
    std::fs::write(&path, public).map_err(|e| format!("{}: {e}", path.display()))
}

fn wall() -> Time {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as Time)
}

/// The computer's time at the start, and from then on a clock nobody can set: a forged time from the network must not
/// empty the counters.
pub fn steady_clock() -> Clock {
    let (from, since) = (wall(), Instant::now());
    Box::new(move || from + since.elapsed().as_secs() as Time)
}

fn reference() -> String {
    crypto::hex(&crypto::random::<5>()).to_uppercase()
}

/// Where a value goes in a text: {{table/record/field}}. Gives the text's own words, or the text with the values in.
fn filled(s: &str, value: &mut impl FnMut(&str) -> Option<String>) -> Option<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some((before, after)) = rest.split_once("{{") {
        let (name, tail) = after.split_once("}}")?;
        out.push_str(before);
        out.push_str(&value(name.trim())?);
        rest = tail;
    }
    out.push_str(rest);
    Some(out)
}

fn fill(v: &Value, value: &mut impl FnMut(&str) -> Option<String>) -> Option<Value> {
    Some(match v {
        Value::String(s) => Value::String(filled(s, value)?),
        Value::Array(a) => Value::Array(a.iter().map(|x| fill(x, value)).collect::<Option<_>>()?),
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, x)| Some((k.clone(), fill(x, value)?))).collect::<Option<_>>()?)
        }
        other => other.clone(),
    })
}

/// Every word and number of the app's own. The values stand next to each other, the names after them: a card number cut
/// into four fields is still one.
fn own_words(v: &Value, values: &mut Vec<String>, names: &mut Vec<String>) {
    match v {
        Value::String(s) => values.push(s.clone()),
        Value::Number(n) => values.push(n.to_string()),
        Value::Array(a) => a.iter().for_each(|x| own_words(x, values, names)),
        Value::Object(o) => o.iter().for_each(|(k, x)| {
            names.push(k.clone());
            own_words(x, values, names)
        }),
        _ => {}
    }
}

impl Gate {
    pub fn open_folder(dir: &Path, clock: Clock, post: Post, tell: Tell) -> Result<Gate> {
        Self::open_with(dir, read_key(&dir.join("gate.key"))?, clock, post, tell)
    }

    /// The same with the key from elsewhere: then the folder, or a backup of it, tells nobody anything.
    pub fn open_with(dir: &Path, keys: GateKeys, clock: Clock, post: Post, tell: Tell) -> Result<Gate> {
        let owner = std::fs::read_to_string(dir.join("owner.pub")).map_err(|e| format!("owner.pub: {e}"))?;
        let path = dir.join("journal");
        if !path.exists() {
            return Err(format!("{}: missing. Without it every limit would start again from zero", path.display()));
        }
        let mut state = State::default();
        let journal = Journal::open(&path, &keys, |e| state.apply(&e))?;
        let gate = Gate {
            name: crypto::gate_name(&keys.public()),
            dir: dir.to_path_buf(),
            keys,
            owner: PublicKey::read(&owner)?,
            sign_in: Mutex::default(),
            written: AtomicU64::new(0),
            disk: Mutex::new(Disk { file: journal.disk()?, safe: 0, broken: false }),
            inner: Mutex::new(Inner { rules: None, state, journal, minute: 0, listed: 0, not_listed: 0 }),
            clock,
            post,
            tell,
        };
        // Before the rules: a gate of version 0.1 has none that open, and its owner needs this file to seal them again.
        write_public(dir, &gate.keys)?;
        gate.write(gate.lock(), vec![Event::Started { at: (gate.clock)() }])?;
        if let Ok(sealed) = std::fs::read_to_string(dir.join("rules.sealed")) {
            gate.take_rules(&sealed, false)?;
        }
        Ok(gate)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A thread that fell over while holding it has written nothing half: events are applied after the disk has them.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self, inner: &Inner) -> Time {
        (self.clock)().max(inner.state.latest)
    }

    /// Writes down what was decided, counts it, lets the next one in, and comes back when the disk has it. An error
    /// means: nothing may leave.
    fn write(&self, mut inner: std::sync::MutexGuard<'_, Inner>, events: Vec<Event>) -> Result<()> {
        let length = inner.journal.append(&self.keys, &events)?;
        self.written.store(length, Ordering::Release);
        for e in &events {
            inner.state.apply(e);
            if let Some(rules) = &inner.rules {
                (self.tell)(rules, e);
            }
        }
        drop(inner);
        let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
        if disk.safe < length && !disk.broken {
            // Everything written up to now goes along, also what came after ours.
            let now = self.written.load(Ordering::Acquire);
            match disk.file.sync_data() {
                Ok(()) => disk.safe = now,
                // What a disk does after a failed write nobody knows. From here on the answer is no, until a restart.
                Err(_) => disk.broken = true,
            }
        }
        if disk.broken { Err("the disk failed".into()) } else { Ok(()) }
    }

    pub fn public(&self) -> String {
        self.keys.public()
    }

    /// New rules: signed by the owner, for this gate, and newer than the ones before.
    pub fn new_rules(&self, sealed: &str) -> Result<i64> {
        self.take_rules(sealed, true)
    }

    fn take_rules(&self, sealed: &str, keep: bool) -> Result<i64> {
        let signed = self.keys.open_rules(sealed).ok_or(
            "these rules were not encrypted for this gate, or by version 0.1: seal them again with the gate.pub \
             from its folder",
        )?;
        let signed = String::from_utf8(signed).map_err(|_| "not rules".to_string())?;
        let s: SignedRules = self.owner.check(&signed).ok_or("these rules were not signed by the owner")?;
        if s.what != "rules" || s.aud != self.name {
            return Err("these rules are for another gate".into());
        }
        let rules = Rules::read(&s.text)?;
        let mut inner = self.lock();
        let current = inner.state.rules_version;
        if s.version < current || (keep && s.version == current) {
            return Err(format!("version {} is not newer than {current}: old rules don't come back", s.version));
        }
        if keep {
            let (new, place) = (self.dir.join("rules.new"), self.dir.join("rules.sealed"));
            let _ = std::fs::remove_file(&new);
            write_private(&new, sealed.as_bytes())?;
            std::fs::rename(&new, &place).map_err(|e| e.to_string())?;
        }
        inner.rules = Some(Arc::new(rules));
        if s.version != current {
            let at = self.now(&inner);
            self.write(inner, vec![Event::Rules { at, version: s.version }])?;
        }
        Ok(s.version)
    }

    fn who(&self, pass: &str, rules: &Rules) -> Option<Who> {
        let fetched = self.sign_in.lock().unwrap_or_else(|e| e.into_inner()).clone();
        pass::check(pass, rules, &fetched, &self.name, (self.clock)())
    }

    /// The company's sign-in has these keys now, and no others.
    pub fn sign_in_has(&self, keys: Vec<PublicKey>) {
        *self.sign_in.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(keys);
    }

    pub fn rules(&self) -> Option<Arc<Rules>> {
        self.lock().rules.clone()
    }

    /// Encrypts new values for the app's database. Needs no pass: it gives nothing away.
    pub fn seal(&self, items: Vec<Asked>) -> Result<Vec<Asked>> {
        let rules = self.rules().ok_or("the gate has no rules yet")?;
        items
            .into_iter()
            .map(|mut i| {
                if !rules::is_record(&i.record) {
                    return Err(format!("\"{}\" can't name a record: letters, digits and _-.:@+ only", i.record));
                }
                for (field, value) in &mut i.fields {
                    if rules.care_of(&i.table, field).is_none() {
                        return Err(format!("{}.{field} isn't in the company's rules", i.table));
                    }
                    *value = self.keys.seal(&i.table, &i.record, field, value)?;
                }
                Ok(i)
            })
            .collect()
    }

    /// Opens what was asked for, here inside. What doesn't open as what it was called stays closed, and is remembered.
    fn look(&self, rules: &Rules, asked: &[Asked]) -> (Vec<Item>, Vec<Asked>, bool) {
        let (mut items, mut open, mut all) = (BTreeMap::<(&str, &str), Item>::new(), Vec::new(), true);
        for a in asked {
            let mut plain = a.clone();
            let item = items.entry((&a.table, &a.record)).or_insert_with(|| Item {
                table: a.table.clone(),
                record: a.record.clone(),
                fields: vec![],
                care: vec![],
            });
            for (field, sealed) in &a.fields {
                match self.keys.open(&a.table, &a.record, field, sealed) {
                    Some(v) => drop(plain.fields.insert(field.clone(), v.to_string())),
                    None => all = false,
                }
                item.fields.push(field.clone());
                item.care.extend(rules.care_of(&a.table, field).map(str::to_string));
            }
            open.push(plain);
        }
        let items = items.into_values().map(|mut i| {
            i.fields.sort();
            i.fields.dedup();
            i.care.sort();
            i.care.dedup();
            i
        });
        (items.collect(), open, all)
    }

    /// Everything that speaks against it. Empty: it may leave.
    fn against(&self, state: &State, case: &Case, now: Time) -> Vec<(Kind, String)> {
        let rules = &*case.rules;
        let mut why: Vec<(Kind, String)> = Vec::new();
        let all = ids(&case.items);
        let n = all.iter().collect::<BTreeSet<_>>().len();
        let Some(who) = &case.who else {
            return vec![(Kind::Impossible, "no valid pass".into())];
        };
        let Some(role) = rules.role.get(&who.role) else {
            return vec![(Kind::Impossible, format!("the role {} doesn't exist", who.role))];
        };
        let mut limit = |kind: Kind, what: &str, of: &Of, span: Time, records: &[u128], most: usize| {
            let count = state.count(of, now, span, records);
            if count > most {
                why.push((kind, format!("{count} records {what}, {most} allowed")));
            }
        };
        limit(Kind::Rule, "for everyone in an hour", &Of::Everyone, HOUR, &all, rules.everyone.per_hour);
        limit(Kind::Rule, "for everyone in a day", &Of::Everyone, DAY, &all, rules.everyone.per_day);
        let kinds: BTreeSet<&String> = case.items.iter().flat_map(|i| &i.care).collect();
        for k in kinds {
            let Some(care) = rules.care.get(k) else { continue };
            let some = ids(case.items.iter().filter(|i| i.care.contains(k)));
            let what = format!("with {k} data for everyone in a day");
            limit(Kind::Rule, &what, &Of::Care(k.clone()), DAY, &some, care.everyone_per_day);
            if case.to.is_none() {
                let what = format!("with {k} data in a day");
                let of = Of::PersonCare(who.person.clone(), k.clone());
                limit(Kind::TooBig, &what, &of, DAY, &some, care.person_per_day);
            }
        }
        let person = Of::Person(who.person.clone());
        let to = case.to.as_ref().map(|t| (t, rules.send_to.get(t)));
        match &to {
            None => {
                limit(Kind::TooBig, "in an hour", &person, HOUR, &all, role.per_hour);
                limit(Kind::TooBig, "in a day", &person, DAY, &all, role.per_day);
                if let Some(most) = who.at_most {
                    let of = Of::Pass(who.person.clone(), who.pass.clone());
                    limit(Kind::Rule, "with this pass", &of, DAY, &all, most);
                }
                if case.outside {
                    let of = Of::AfterOutsideText(who.person.clone());
                    limit(
                        Kind::TooBig,
                        "after outside text in a day",
                        &of,
                        DAY,
                        &all,
                        rules.after_outside_text.per_day,
                    );
                }
            }
            Some((name, Some(d))) => {
                limit(Kind::TooBig, &format!("to {name} in a day"), &Of::SentTo(name.to_string()), DAY, &all, d.per_day)
            }
            Some((_, None)) => {}
        }
        let mut no = |kind: Kind, what: String| why.push((kind, what));
        if let Some((at, for_what)) = state.locked.get(&who.person) {
            no(Kind::Rule, format!("locked out since {}: {for_what}", when(*at)));
        }
        if !case.all_opened {
            no(Kind::Impossible, "a value that isn't what it was called".into());
        }
        if n == 0 && case.to.is_none() {
            no(Kind::Impossible, "nothing was asked for".into());
        }
        let most = match &to {
            Some((_, d)) => d.map_or(0, |d| d.at_once),
            None if case.outside => role.at_once.min(rules.after_outside_text.at_once),
            None => role.at_once,
        };
        if n > most {
            no(Kind::TooBig, format!("{n} records at once, {most} allowed"));
        }
        if !role.at_work(now) {
            no(Kind::Rule, "outside the hours of this role".into());
        }
        let mut fields = BTreeSet::new();
        for i in &case.items {
            if rules.is_decoy(&i.table, &i.record) {
                no(Kind::Decoy, format!("{DECOY}{}/{}", i.table, i.record));
            }
            fields.extend(i.fields.iter().map(|f| (i.table.as_str(), f.as_str())));
        }
        for (t, f) in fields {
            if rules.care_of(t, f).is_none() {
                no(Kind::Impossible, format!("{t}.{f} isn't in the rules"));
            }
            match &to {
                None if !role.sees(t, f) => no(Kind::Rule, format!("the role {} may not see {t}.{f}", who.role)),
                Some((name, Some(d))) if !d.receives(t, f) => no(Kind::Rule, format!("{name} may not receive {t}.{f}")),
                _ => {}
            }
            if !who.pass_allows(t, f) {
                no(Kind::Rule, format!("this pass is not for {t}.{f}"));
            }
        }
        if let Some((name, d)) = to {
            let Some(d) = d else {
                no(Kind::Impossible, format!("there is no place called {name}"));
                return why;
            };
            if !role.may_send.contains(name) {
                no(Kind::Rule, format!("the role {} may not send to {name}", who.role));
            }
            if case.outside && !rules.after_outside_text.may_send {
                no(Kind::Rule, "nothing is sent after outside text".into());
            }
            let today = state.text_today(name, now) + case.words_bytes;
            if case.words_bytes > d.text_at_once || today > d.text_per_day {
                no(Kind::Rule, format!("too many words of the app's own: {} bytes, {today} today", case.words_bytes));
            }
            for p in text::problems(&case.words, &d.never_say) {
                no(Kind::Rule, format!("the text holds {p}"));
            }
        }
        why
    }

    /// Judges, writes the judgement down, and only then answers. `Err` is the reference of a refusal.
    fn judge(&self, case: &Case) -> std::result::Result<(), String> {
        let mut inner = self.lock();
        let now = self.now(&inner);
        let reference = reference();
        let mut why = self.against(&inner.state, case, now);
        let person = case.who.as_ref().map(|w| w.person.clone());
        let fingerprint = self.fingerprint(case);
        let approval = inner.state.approved.get(&fingerprint).filter(|(_, until)| *until > now).cloned();
        let approved = approval.filter(|_| why.iter().any(|(k, _)| *k == Kind::TooBig));
        if approved.is_some() {
            why.retain(|(k, _)| *k != Kind::TooBig);
        }
        let watching = case.rules.watch_only;
        if why.is_empty() || (watching && why.iter().all(|(k, _)| *k != Kind::Impossible)) {
            let who = case.who.clone().expect("no pass is a reason against");
            let released = Event::Released {
                at: now,
                person: who.person,
                role: who.role,
                pass: who.pass,
                items: case.items.clone(),
                to: case.to.clone(),
                text_bytes: case.words_bytes,
                outside: case.outside,
                approved: approved.map(|(by, _)| (by, fingerprint)),
                would_refuse: why.into_iter().map(|(_, w)| w).collect(),
            };
            // No disk, no answer: what isn't written down would be forgotten at the next start.
            return self.write(inner, vec![released]).map_err(|_| reference);
        }
        let known = person.as_ref().is_some_and(|p| !inner.state.locked.contains_key(p));
        if !known {
            if now - inner.minute >= 60 {
                (inner.minute, inner.listed) = (now, 0);
            }
            inner.listed += 1;
            if inner.listed > LISTED_A_MINUTE {
                inner.not_listed += 1;
                return Err(reference);
            }
        }
        let only_too_big = known && why.iter().all(|(k, _)| *k == Kind::TooBig);
        let mut events = vec![Event::Refused {
            at: now,
            reference: reference.clone(),
            person: person.clone(),
            why: why.iter().map(|(_, w)| w.clone()).collect(),
            items: case.items.clone(),
            to: case.to.clone(),
            can_be_approved: only_too_big.then_some(fingerprint),
            not_listed: std::mem::take(&mut inner.not_listed),
        }];
        if let (Some(p), true) = (&person, known) {
            let lock = &case.rules.lock;
            let n = inner.state.refusals_with_this(p, now, lock.within_minutes * 60);
            let decoy = why.iter().find(|(k, _)| *k == Kind::Decoy).map(|(_, w)| w.clone());
            let reason = decoy.or((n >= lock.refusals).then(|| format!("{n} refused requests")));
            events.extend(reason.map(|why| Event::Locked { at: now, person: p.clone(), why }));
        }
        let _ = self.write(inner, events);
        Err(reference)
    }

    /// The same person asking for the same records and fields, for the same place, with the same words.
    fn fingerprint(&self, case: &Case) -> String {
        let person = case.who.as_ref().map(|w| &w.person);
        let items: Vec<_> = case.items.iter().map(|i| (&i.table, &i.record, &i.fields)).collect();
        let all = json!([person, case.to, items, case.outside, case.body]);
        crypto::hex(&crypto::sha256(all.to_string().as_bytes())[..16])
    }

    fn refuse_early(&self) -> Answer {
        Answer::Refused { reference: reference() }
    }

    pub fn open(&self, ask: OpenRequest) -> Answer {
        let Some(rules) = self.rules().filter(|_| ask.items.len() <= MOST_ITEMS) else { return self.refuse_early() };
        let (items, open, all_opened) = self.look(&rules, &ask.items);
        let case = Case {
            who: self.who(&ask.pass, &rules),
            rules,
            items,
            all_opened,
            to: None,
            words: String::new(),
            words_bytes: 0,
            outside: ask.after_outside_text,
            body: Value::Null,
        };
        match self.judge(&case) {
            Ok(()) => Answer::Released(open),
            Err(reference) => Answer::Refused { reference },
        }
    }

    /// Puts the values into the body and hands it to the place itself. The app gets a number back, never an answer's
    /// text: a place that repeats what it was sent would be a way around the gate.
    pub fn send(&self, ask: SendRequest) -> Answer {
        let Some(rules) = self.rules().filter(|_| ask.items.len() <= MOST_ITEMS) else { return self.refuse_early() };
        let (items, open, mut all_opened) = self.look(&rules, &ask.items);
        let mut values = BTreeMap::new();
        for a in &open {
            for (f, v) in &a.fields {
                values.insert(format!("{}/{}/{f}", a.table, a.record), v.clone());
            }
        }
        let bare = fill(&ask.body, &mut |_| Some(String::new())).unwrap_or(Value::Null);
        let full = fill(&ask.body, &mut |name| values.get(name).cloned());
        all_opened &= full.is_some();
        let (mut words, mut names) = (Vec::new(), Vec::new());
        own_words(&bare, &mut words, &mut names);
        words.append(&mut names);
        let case = Case {
            who: self.who(&ask.pass, &rules),
            rules: rules.clone(),
            items,
            all_opened,
            to: Some(ask.to.clone()),
            words: words.join(" "),
            words_bytes: bare.to_string().len(),
            outside: ask.after_outside_text,
            body: ask.body,
        };
        match (self.judge(&case), rules.send_to.get(&ask.to), full) {
            (Ok(()), Some(place), Some(body)) => Answer::Sent((self.post)(place, &body).unwrap_or(0)),
            (Err(reference), _, _) => Answer::Refused { reference },
            _ => self.refuse_early(),
        }
    }

    /// An order of somebody who may approve, or of the owner. Here the answers are plain: the app can't reach this.
    pub fn order(&self, signed: &str) -> Result<Value> {
        let rules = self.rules().ok_or("the gate has no rules yet")?;
        let claimed: Order = crypto::unchecked(signed).ok_or("not an order")?;
        let by = claimed.sub.clone();
        let o: Order = if by == OWNER {
            self.owner.check(signed)
        } else {
            let person = rules.person.get(&by).filter(|p| rules.role.get(&p.role).is_some_and(|r| r.may_approve));
            person.and_then(|p| PublicKey::read(p.key.as_deref()?).ok()?.check(signed))
        }
        .ok_or("signed by nobody who may give orders here")?;
        let inner = self.lock();
        let now = self.now(&inner);
        if o.what != ORDER
            || o.iss != pass::SELF
            || o.aud != self.name
            || o.iat > now + 60
            || o.exp <= now
            || o.exp - o.iat > ORDER_LIVES
        {
            return Err("this order is for another gate, or too old".into());
        }
        if inner.state.order_was_used(&o.jti) {
            return Err("this order was used already".into());
        }
        if inner.state.locked.contains_key(&by) {
            return Err(format!("{by} is locked out"));
        }
        let used = Event::Order { at: now, id: o.jti.clone(), until: o.exp };
        let waiting = inner.state.waiting.get(&o.about).cloned();
        let find = || waiting.clone().ok_or(format!("nothing is waiting under {}", o.about));
        match o.order.as_str() {
            "look" => {
                let w = find()?;
                let records: Vec<String> = w.items.iter().map(|i| format!("{}/{}", i.table, i.record)).collect();
                let fields: BTreeSet<String> =
                    w.items.iter().flat_map(|i| i.fields.iter().map(move |f| format!("{}.{f}", i.table))).collect();
                self.write(inner, vec![used])?;
                Ok(json!({"person": w.person, "asked_at": w.at, "records": records.len(), "fields": fields, "to": w.to,
                    "why_not": w.why, "first": records.iter().take(20).collect::<Vec<_>>()}))
            }
            "approve" => {
                let w = find()?;
                if w.person == by {
                    return Err("nobody says yes to themselves".into());
                }
                let until = now + APPROVAL;
                let yes = Event::Approved { at: now, reference: o.about, fingerprint: w.fingerprint, by, until };
                self.write(inner, vec![used, yes])?;
                Ok(json!({"approved": w.items.len(), "for": w.person, "until": until}))
            }
            "unlock" => {
                if o.about == by {
                    return Err("nobody unlocks themselves".into());
                }
                if !inner.state.locked.contains_key(&o.about) {
                    return Err(format!("{} isn't locked out", o.about));
                }
                let open = Event::Unlocked { at: now, person: o.about.clone(), by };
                self.write(inner, vec![used, open])?;
                Ok(json!({"unlocked": o.about}))
            }
            _ => Err("an order is look, approve or unlock".into()),
        }
    }
}

/// A signed order, ready to hand over.
pub fn give_order(key: &OwnKey, by: &str, gate: &str, order: &str, about: &str, now: Time) -> Result<String> {
    key.sign(&Order {
        what: ORDER.into(),
        iss: pass::SELF.into(),
        sub: by.into(),
        aud: gate.into(),
        iat: now,
        exp: now + ORDER_LIVES / 2,
        jti: crypto::hex(&crypto::random::<16>()),
        order: order.into(),
        about: about.into(),
    })
}
