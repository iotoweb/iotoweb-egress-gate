//! What the gate remembers: who opened which records when, who is locked out, which requests wait for a second person.
//! It changes only through an `Event`, and every event is on the disk before anything leaves (`journal`), so a
//! restart brings back exactly this.

use crate::crypto::record_id;
use crate::{DAY, HOUR, Time};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};

/// One record somebody asked for, as the gate itself saw it when it opened the values.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Item {
    pub table: String,
    pub record: String,
    pub fields: Vec<String>,
    /// The kinds of data in it ("secret"), by the rules of that moment
    #[serde(default)]
    pub care: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Started {
        at: Time,
    },
    Rules {
        at: Time,
        version: i64,
    },
    Released {
        at: Time,
        person: String,
        role: String,
        pass: String,
        items: Vec<Item>,
        /// Where the gate sent it. Empty: to the app, for the person to see.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default)]
        text_bytes: usize,
        #[serde(default)]
        outside: bool,
        /// The second person who said yes, and the fingerprint of what they said yes to
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved: Option<(String, String)>,
        /// What the rules would have said, while they only watch
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        would_refuse: Vec<String>,
    },
    Refused {
        at: Time,
        reference: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        person: Option<String>,
        why: Vec<String>,
        items: Vec<Item>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        /// Only too big: a second person may say yes to exactly this request (its fingerprint)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        can_be_approved: Option<String>,
        /// Refusals before this one that were not written down, because there were too many
        #[serde(default)]
        not_listed: u64,
    },
    Locked {
        at: Time,
        person: String,
        why: String,
    },
    Unlocked {
        at: Time,
        person: String,
        by: String,
    },
    Approved {
        at: Time,
        reference: String,
        fingerprint: String,
        by: String,
        until: Time,
    },
    /// A signed order was used, so the same one can't be played again
    Order {
        at: Time,
        id: String,
        until: Time,
    },
}

/// Records with the last time each left. A record counts once in a window, however often it is opened.
#[derive(Debug, Default, Clone)]
pub struct Window {
    last: HashMap<u128, Time>,
    by_time: BTreeSet<(Time, u128)>,
}

impl Window {
    pub fn add(&mut self, now: Time, records: &[u128]) {
        for r in records {
            if let Some(t) = self.last.insert(*r, now) {
                self.by_time.remove(&(t, *r));
            }
            self.by_time.insert((now, *r));
        }
    }

    fn forget(&mut self, before: Time) {
        while let Some(&(t, r)) = self.by_time.first().filter(|(t, _)| *t <= before) {
            self.by_time.remove(&(t, r));
            self.last.remove(&r);
        }
    }

    /// How many different records will have left in the `span` up to now, if these leave too. At any moment the count
    /// of any past stretch of that length is at most this, so the limit holds for every 24 hours, not just from midnight.
    pub fn with(&self, now: Time, span: Time, records: &[u128]) -> usize {
        let from = now - span;
        let inside = self.by_time.range((from + 1, 0)..).count();
        let new: BTreeSet<u128> =
            records.iter().copied().filter(|r| self.last.get(r).is_none_or(|t| *t <= from)).collect();
        inside + new.len()
    }
}

/// Whose count it is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Of {
    Everyone,
    Person(String),
    PersonCare(String, String),
    Care(String),
    AfterOutsideText(String),
    Pass(String, String),
    SentTo(String),
}

#[derive(Debug, Clone)]
pub struct Waiting {
    pub person: String,
    pub fingerprint: String,
    pub at: Time,
    pub items: Vec<Item>,
    pub to: Option<String>,
    pub why: Vec<String>,
}

#[derive(Debug, Default)]
pub struct State {
    windows: HashMap<Of, Window>,
    text: HashMap<String, VecDeque<(Time, usize)>>,
    refusals: HashMap<String, VecDeque<Time>>,
    pub locked: HashMap<String, (Time, String)>,
    pub waiting: HashMap<String, Waiting>,
    /// fingerprint of a request → who said yes, until when
    pub approved: HashMap<String, (String, Time)>,
    orders: HashMap<String, Time>,
    pub rules_version: i64,
    /// The latest time in the journal. The gate's clock never runs back behind it.
    pub latest: Time,
    cleaned: Time,
}

pub fn ids<'a>(items: impl IntoIterator<Item = &'a Item>) -> Vec<u128> {
    items.into_iter().map(|i| record_id(&i.table, &i.record)).collect()
}

impl State {
    pub fn count(&self, of: &Of, now: Time, span: Time, records: &[u128]) -> usize {
        match self.windows.get(of) {
            Some(w) => w.with(now, span, records),
            None => records.iter().collect::<BTreeSet<_>>().len(),
        }
    }

    pub fn text_today(&self, to: &str, now: Time) -> usize {
        self.text.get(to).map_or(0, |t| t.iter().filter(|(at, _)| *at > now - DAY).map(|(_, n)| n).sum())
    }

    /// How many refusals this person has in the last `span`, this one included.
    pub fn refusals_with_this(&self, person: &str, now: Time, span: Time) -> usize {
        1 + self.refusals.get(person).map_or(0, |r| r.iter().filter(|at| **at > now - span).count())
    }

    pub fn order_was_used(&self, id: &str) -> bool {
        self.orders.contains_key(id)
    }

    pub fn apply(&mut self, event: &Event) {
        let at = match event {
            Event::Released { at, person, pass, items, to, text_bytes, outside, approved, .. } => {
                let all = ids(items);
                if let Some((_, fingerprint)) = approved {
                    self.approved.remove(fingerprint);
                }
                let mut add = |of: Of, records: &[u128]| self.windows.entry(of).or_default().add(*at, records);
                add(Of::Everyone, &all);
                let kinds: BTreeSet<&String> = items.iter().flat_map(|i| &i.care).collect();
                let of_kind = |k: &String| ids(items.iter().filter(|i| i.care.contains(k)));
                for k in &kinds {
                    add(Of::Care(k.to_string()), &of_kind(k));
                }
                if let Some(to) = to {
                    add(Of::SentTo(to.clone()), &all);
                    self.text.entry(to.clone()).or_default().push_back((*at, *text_bytes));
                } else {
                    add(Of::Pass(person.clone(), pass.clone()), &all);
                    // What a second person agreed to doesn't use up the first one's own day.
                    if approved.is_none() {
                        add(Of::Person(person.clone()), &all);
                        for k in &kinds {
                            add(Of::PersonCare(person.clone(), k.to_string()), &of_kind(k));
                        }
                    }
                    if *outside {
                        add(Of::AfterOutsideText(person.clone()), &all);
                    }
                }
                *at
            }
            Event::Refused { at, reference, person, why, items, to, can_be_approved, .. } => {
                if let Some(p) = person {
                    self.refusals.entry(p.clone()).or_default().push_back(*at);
                    if let Some(f) = can_be_approved {
                        let w = Waiting {
                            person: p.clone(),
                            fingerprint: f.clone(),
                            at: *at,
                            items: items.clone(),
                            to: to.clone(),
                            why: why.clone(),
                        };
                        self.waiting.insert(reference.clone(), w);
                    }
                }
                *at
            }
            Event::Locked { at, person, why } => {
                self.locked.insert(person.clone(), (*at, why.clone()));
                *at
            }
            Event::Unlocked { at, person, .. } => {
                self.locked.remove(person);
                self.refusals.remove(person);
                *at
            }
            Event::Approved { at, reference, fingerprint, by, until } => {
                self.waiting.remove(reference);
                self.approved.insert(fingerprint.clone(), (by.clone(), *until));
                *at
            }
            Event::Order { at, id, until } => {
                self.orders.insert(id.clone(), *until);
                *at
            }
            Event::Rules { at, version } => {
                self.rules_version = *version;
                *at
            }
            Event::Started { at } => *at,
        };
        self.latest = self.latest.max(at);
        self.clean(at);
    }

    /// Once a minute, drop what no limit looks at any more.
    fn clean(&mut self, now: Time) {
        if now - self.cleaned < 60 {
            return;
        }
        self.cleaned = now;
        self.windows.retain(|_, w| {
            w.forget(now - DAY);
            !w.last.is_empty()
        });
        self.text.retain(|_, t| {
            t.retain(|(at, _)| *at > now - DAY);
            !t.is_empty()
        });
        self.refusals.retain(|_, r| {
            r.retain(|at| *at > now - DAY);
            !r.is_empty()
        });
        self.waiting.retain(|_, w| w.at > now - DAY);
        self.approved.retain(|_, (_, until)| *until > now);
        self.orders.retain(|_, until| *until > now);
    }
}

/// How long a second person's yes is good for.
pub const APPROVAL: Time = HOUR;

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_record_counts_once_in_a_window() {
        let mut w = Window::default();
        w.add(0, &[1, 2, 3]);
        assert_eq!(w.with(10, HOUR, &[3, 4, 4]), 4);
        assert_eq!(w.with(HOUR, HOUR, &[3]), 1, "the others left the window");
        w.add(HOUR, &[3]);
        assert_eq!(w.with(HOUR + 1, DAY, &[]), 3);
        w.forget(0);
        assert_eq!(w.last.len(), 1);
    }

    proptest! {
        /// Whatever is asked, in whatever order and at whatever times: no stretch of 24 hours ever holds more than the limit.
        #[test]
        fn no_24_hours_ever_hold_more_than_the_limit(
            steps in prop::collection::vec((0i64..DAY / 3, prop::collection::vec(0u128..400, 1..30)), 1..120),
            limit in 1usize..120,
        ) {
            let (mut w, mut now, mut left) = (Window::default(), 0, Vec::new());
            for (wait, records) in steps {
                now += wait;
                w.forget(now - DAY);
                if w.with(now, DAY, &records) <= limit {
                    w.add(now, &records);
                    left.extend(records.iter().map(|r| (now, *r)));
                }
            }
            for (start, _) in &left {
                let n: BTreeSet<u128> =
                    left.iter().filter(|(t, _)| (*start..start + DAY).contains(t)).map(|(_, r)| *r).collect();
                prop_assert!(n.len() <= limit, "{} records in 24 hours, limit {limit}", n.len());
            }
        }
    }
}
