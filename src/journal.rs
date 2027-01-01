//! Everything the gate decided, in one file only it can read. A line is on the disk before the answer leaves, and each is
//! bound to the line before it: nobody can take one out of the middle, and a restart never forgets what has already left.

use crate::crypto::{GateKeys, Result};
use crate::state::Event;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub struct Journal {
    file: File,
    before: [u8; 16],
    /// How long the file is up to its last good line
    good: u64,
}

impl Journal {
    /// Reads the whole journal and hands over each event in order. Only one gate at a time can hold it: two, each with
    /// counters of its own, would let twice as much out.
    pub fn open(path: &Path, keys: &GateKeys, mut each: impl FnMut(Event)) -> Result<Journal> {
        let fail = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path).map_err(fail)?;
        file.try_lock().map_err(|_| format!("{}: another gate is using it", path.display()))?;
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(fail)?;
        let (before, good) = Self::replay(path, &text, keys, &mut each)?;
        file.set_len(good).map_err(fail)?;
        file.seek(SeekFrom::Start(good)).map_err(fail)?;
        Ok(Journal { file, before, good })
    }

    /// The same for reading only, also while a gate is running.
    pub fn read(path: &Path, keys: &GateKeys, mut each: impl FnMut(Event)) -> Result<()> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::replay(path, &text, keys, &mut each).map(|_| ())
    }

    fn replay(path: &Path, text: &str, keys: &GateKeys, each: &mut impl FnMut(Event)) -> Result<([u8; 16], u64)> {
        let (mut before, mut good) = ([0u8; 16], 0u64);
        for (n, line) in text.split_inclusive('\n').enumerate() {
            // A line without its end was being written when the power went. Its answer never left, so it goes.
            let Some(whole) = line.strip_suffix('\n') else { break };
            let broken = || format!("{}: line {} was changed, or lines before it are missing", path.display(), n + 1);
            let (plain, tag) = keys.open_line(&before, whole).ok_or_else(broken)?;
            each(serde_json::from_slice(&plain).map_err(|e| format!("line {}: {e}", n + 1))?);
            before = tag;
            good += line.len() as u64;
        }
        Ok((before, good))
    }

    /// Writes the events and waits for the disk.
    pub fn write(&mut self, keys: &GateKeys, events: &[Event]) -> Result<()> {
        self.append(keys, events)?;
        self.file.sync_data().map_err(|e| e.to_string())
    }

    /// The same file, for whoever waits for the disk while others go on writing.
    pub fn disk(&self) -> Result<File> {
        self.file.try_clone().map_err(|e| e.to_string())
    }

    /// Writes the events without waiting, and says how long the file is with them. Nothing may leave before that much
    /// of it is on the disk.
    pub fn append(&mut self, keys: &GateKeys, events: &[Event]) -> Result<u64> {
        let (mut before, mut lines) = (self.before, String::new());
        for e in events {
            let (line, tag) = keys.seal_line(&before, &serde_json::to_vec(e).map_err(|e| e.to_string())?);
            lines.push_str(&line);
            lines.push('\n');
            before = tag;
        }
        if let Err(e) = self.file.write_all(lines.as_bytes()) {
            // Half a line must not stay in front of the next one.
            let _ = self.file.set_len(self.good);
            let _ = self.file.seek(SeekFrom::Start(self.good));
            return Err(e.to_string());
        }
        self.before = before;
        self.good += lines.len() as u64;
        Ok(self.good)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &Path, keys: &GateKeys) -> Result<Vec<i64>> {
        let mut seen = vec![];
        Journal::open(path, keys, |e| {
            if let Event::Started { at } = e {
                seen.push(at)
            }
        })?;
        Ok(seen)
    }

    #[test]
    fn it_comes_back_as_it_was_and_shows_every_change() {
        let name = crate::crypto::hex(&crate::crypto::random::<6>());
        let dir = std::env::temp_dir().join(format!("egress-gate-journal-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, keys) = (dir.join("journal"), GateKeys::from_secret(&[7; 32]));
        let mut j = Journal::open(&path, &keys, |_| {}).unwrap();
        for at in 1..=5 {
            j.write(&keys, &[Event::Started { at }]).unwrap();
        }
        assert!(Journal::open(&path, &keys, |_| {}).is_err(), "a second gate on the same journal");
        drop(j);
        assert_eq!(read(&path, &keys).unwrap(), [1, 2, 3, 4, 5]);
        let whole = std::fs::read_to_string(&path).unwrap();
        assert!(!whole.contains("started"), "it is encrypted");
        let lines: Vec<&str> = whole.lines().collect();
        let without = |i: usize| {
            let kept: Vec<&str> = lines.iter().enumerate().filter(|(n, _)| *n != i).map(|(_, l)| *l).collect();
            kept.join("\n") + "\n"
        };
        for i in 0..4 {
            std::fs::write(&path, without(i)).unwrap();
            assert!(read(&path, &keys).is_err(), "line {i} is missing and nobody noticed");
        }
        // The power went in the middle of a line.
        std::fs::write(&path, &whole[..whole.len() - 9]).unwrap();
        assert_eq!(read(&path, &keys).unwrap(), [1, 2, 3, 4]);
        assert!(read(&path, &GateKeys::from_secret(&[8; 32])).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
