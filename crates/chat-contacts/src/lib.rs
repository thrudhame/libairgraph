//! App-local nicknames. The file neither creates nor authenticates conversations.
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

pub const FILE_NAME: &str = "contacts.toml";
pub type Id = [u8; 32];
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Clone, Debug, Default)]
pub struct Contacts(BTreeMap<String, String>);

pub fn hex(id: &Id) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn validate_nickname(name: &str) -> Result<()> {
    if name.is_empty() || name.trim() != name || name.chars().any(char::is_control) {
        return Err(
            "nickname must be nonempty text without control characters or surrounding whitespace"
                .into(),
        );
    }
    Ok(())
}

impl Contacts {
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    fn parse(text: &str) -> Result<Self> {
        let rows: BTreeMap<String, String> = toml::from_str(text)?;
        let mut contacts = Self::default();
        for (key, nickname) in rows {
            if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid full conversation ID: {key}").into());
            }
            let key = key.to_ascii_lowercase();
            if contacts.0.contains_key(&key) {
                return Err(format!("duplicate conversation ID: {key}").into());
            }
            contacts.insert(key, &nickname)?;
        }
        Ok(contacts)
    }

    pub fn nickname(&self, id: &Id) -> Option<&str> {
        self.0.get(&hex(id)).map(String::as_str)
    }

    pub fn set(&mut self, id: &Id, nickname: &str) -> Result<()> {
        self.insert(hex(id), nickname)
    }

    fn insert(&mut self, key: String, nickname: &str) -> Result<()> {
        validate_nickname(nickname)?;
        if self
            .0
            .iter()
            .any(|(id, existing)| *id != key && existing == nickname)
        {
            return Err(format!("nickname already in use: {nickname}").into());
        }
        self.0.insert(key, nickname.into());
        Ok(())
    }

    /// Write in the same directory and publish only after the staged file syncs.
    /// Fixture generation uses no-clobber; chat replacement holds the node lock.
    pub fn save(&self, path: &Path, replace: bool) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut output = tempfile::NamedTempFile::new_in(parent)?;
        output.write_all(toml::to_string(&self.0)?.as_bytes())?;
        output.as_file().sync_all()?;
        if replace {
            output.persist(path)?;
        } else {
            output.persist_noclobber(path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_replace_without_overwriting_an_existing_fixture_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let id = [0xab; 32];
        let mut contacts = Contacts::load(&path).unwrap();
        assert_eq!(contacts.nickname(&id), None);
        contacts.set(&id, "Friend \"B\"").unwrap();
        assert!(contacts.set(&[0; 32], "Friend \"B\"").is_err());
        assert!(contacts.set(&id, "a\nb").is_err());
        contacts.save(&path, false).unwrap();
        contacts.set(&id, "Friend C").unwrap();
        assert!(contacts.save(&path, false).is_err());
        assert_eq!(
            Contacts::load(&path).unwrap().nickname(&id),
            Some("Friend \"B\"")
        );
        contacts.save(&path, true).unwrap();
        assert_eq!(
            Contacts::load(&path).unwrap().nickname(&id),
            Some("Friend C")
        );
    }

    #[test]
    fn parser_validates_full_ids_and_global_nickname_uniqueness() {
        assert!(Contacts::parse("deadbeef = 'short'").is_err());
        assert!(
            Contacts::parse(&format!(
                "{} = 'a'\n{} = 'b'",
                "AB".repeat(32),
                "ab".repeat(32)
            ))
            .is_err()
        );
        assert!(
            Contacts::parse(&format!(
                "{} = 'same'\n{} = 'same'",
                "01".repeat(32),
                "23".repeat(32)
            ))
            .is_err()
        );
    }
}
