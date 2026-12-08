//! The address book: named goose addresses the person keeps in `contacts.json`, beside `settings.json`.
//! A convenience only: it never blocks or hides an address or a send. Nothing secret is in the file.

use std::path::Path;

use serde_json::{json, Value};

/// Most entries kept, and the longest name: the file stays small and the screens stay readable.
pub const MAX_CONTACTS: usize = 500;
pub const MAX_NAME: usize = 40;

#[derive(Clone, Debug, PartialEq)]
pub struct Contact {
    pub name: String,
    /// The goose1 form, as the wallet's own address check writes it.
    pub address: String,
}

#[derive(Default)]
pub struct Book {
    pub list: Vec<Contact>,
}

/// A name as typed, tidied: spaces at the ends and doubled spaces go; empty, too long or with control characters is refused.
pub fn clean_name(s: &str) -> Result<String, String> {
    let n = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if n.is_empty() {
        return Err("Give this address a name.".into());
    }
    if n.chars().count() > MAX_NAME {
        return Err(format!("A name is at most {MAX_NAME} characters."));
    }
    if n.chars().any(char::is_control) {
        return Err("A name is plain text.".into());
    }
    Ok(n)
}

impl Book {
    pub fn load(dir: &Path) -> Book {
        let path = dir.join("contacts.json");
        let t = match std::fs::read(&path) {
            Ok(t) if t.len() <= 1 << 20 => t,
            _ => return Book::default(),
        };
        let v: Value = serde_json::from_slice(&t).unwrap_or(Value::Null);
        let list = v
            .get("contacts")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|c| {
                        let name = clean_name(c.get("name")?.as_str()?).ok()?;
                        let address = c.get("address")?.as_str()?.to_string();
                        Some(Contact { name, address })
                    })
                    .collect::<Vec<Contact>>()
            })
            .unwrap_or_default();
        // a hand-edited file may hold the same address twice: the first one stays, as `put` promises
        let mut seen = std::collections::HashSet::new();
        let list = list.into_iter().filter(|c| seen.insert(c.address.clone())).take(MAX_CONTACTS).collect();
        Book { list }
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let v = json!({"contacts": self.list.iter().map(|c| json!({"name": c.name, "address": c.address})).collect::<Vec<_>>()});
        goose_update::save(&dir.join("contacts.json"), (serde_json::to_string_pretty(&v).unwrap() + "\n").as_bytes())
    }

    /// Adds a contact, or (with `was`, the address it had) changes one in place. `address` must already be checked
    /// and written in the goose1 form. Two entries never share an address.
    pub fn put(&mut self, name: &str, address: &str, was: Option<&str>) -> Result<(), String> {
        let name = clean_name(name)?;
        let at = match was {
            Some(w) => Some(self.list.iter().position(|c| c.address == w).ok_or("That entry is no longer in the address book.")?),
            None => None,
        };
        if let Some(c) = self.list.iter().enumerate().find(|(i, c)| c.address == address && Some(*i) != at).map(|(_, c)| c) {
            return Err(format!("That address is already saved as {}.", c.name));
        }
        let c = Contact { name, address: address.to_string() };
        match at {
            Some(i) => self.list[i] = c,
            None => {
                if self.list.len() >= MAX_CONTACTS {
                    return Err(format!("The address book holds {MAX_CONTACTS} addresses. Delete one first."));
                }
                self.list.push(c);
            }
        }
        Ok(())
    }

    pub fn remove(&mut self, address: &str) -> Result<(), String> {
        let n = self.list.len();
        self.list.retain(|c| c.address != address);
        if self.list.len() == n {
            return Err("That entry is no longer in the address book.".into());
        }
        Ok(())
    }

    /// Newest last as saved; the screens sort by name.
    pub fn to_json(&self) -> Value {
        json!(self.list.iter().map(|c| json!({"name": c.name, "address": c.address})).collect::<Vec<_>>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_tidied_and_checked() {
        assert_eq!(clean_name("  Mum   and Dad ").unwrap(), "Mum and Dad");
        assert!(clean_name("   ").is_err());
        assert!(clean_name(&"x".repeat(41)).is_err());
        assert!(clean_name("a\u{7}b").is_err());
    }

    #[test]
    fn add_edit_delete_and_no_duplicate_address() {
        let mut b = Book::default();
        b.put("Mum", "goose1aaa", None).unwrap();
        b.put("Pool", "goose1bbb", None).unwrap();
        assert!(b.put("Again", "goose1aaa", None).unwrap_err().contains("Mum"));
        b.put("Mother", "goose1ccc", Some("goose1aaa")).unwrap();
        assert_eq!(b.list[0], Contact { name: "Mother".into(), address: "goose1ccc".into() });
        // renaming in place keeps the address
        b.put("Pool 2", "goose1bbb", Some("goose1bbb")).unwrap();
        assert!(b.put("x", "goose1ddd", Some("goose1zzz")).is_err());
        b.remove("goose1bbb").unwrap();
        assert!(b.remove("goose1bbb").is_err());
        assert_eq!(b.list.len(), 1);
    }

    #[test]
    fn the_book_survives_a_restart_and_ignores_a_broken_file() {
        let d = std::env::temp_dir().join(format!("goose-contacts-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let mut b = Book::default();
        b.put("Mum", "goose1aaa", None).unwrap();
        b.save(&d).unwrap();
        assert_eq!(Book::load(&d).list, b.list);
        std::fs::write(
            d.join("contacts.json"),
            br#"{"contacts":[{"name":"A","address":"goose1x"},{"name":"B","address":"goose1x"},{"name":"C","address":"goose1y"}]}"#,
        )
        .unwrap();
        assert_eq!(Book::load(&d).list.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["A", "C"]);
        std::fs::write(d.join("contacts.json"), b"not json").unwrap();
        assert!(Book::load(&d).list.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
