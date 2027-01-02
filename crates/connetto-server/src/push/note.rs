//! What a pending wake tells its device, fitted into one push note.

use connetto_core::messages::push::{PUSH_NOTE_PADDED_LEN, PushNote};
use std::collections::{BTreeMap, BTreeSet};

/// The most an encoded note takes besides its names and alert, a map of two
/// entries, both keys, and the longest array and string headers of this size.
const ENVELOPE: usize = 1 + 1 + "instances".len() + 3 + 1 + "alert".len() + 3;
/// The longest header of an encoded name.
const NAME_HEADER: usize = 3;

/// The names of the changed queries, each with its alert texts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WakeContent(BTreeMap<String, BTreeSet<String>>);

impl WakeContent {
    /// Adds the query `name`, showing `text` when it has one.
    pub(crate) fn add(&mut self, name: String, text: Option<String>) {
        self.0
            .entry(name)
            .or_default()
            .extend(text.filter(|text| !text.is_empty()));
    }

    /// Adds everything `other` holds.
    pub(crate) fn merge(&mut self, other: Self) {
        for (name, texts) in other.0 {
            self.0.entry(name).or_default().extend(texts);
        }
    }

    /// The note, its names in order and its texts one per line, both cut where
    /// the padded length ends.
    pub(crate) fn note(&self) -> PushNote {
        let mut room = PUSH_NOTE_PADDED_LEN - ENVELOPE;
        let mut instances = Vec::with_capacity(self.0.len());
        for name in self.0.keys() {
            let Some(left) = room.checked_sub(NAME_HEADER + name.len()) else {
                break;
            };
            room = left;
            instances.push(name.clone());
        }
        let mut alert = String::new();
        for text in self.0.values().flatten() {
            if !alert.is_empty() {
                alert.push('\n');
            }
            alert.push_str(text);
        }
        let mut end = alert.len().min(room);
        while !alert.is_char_boundary(end) {
            end -= 1;
        }
        alert.truncate(end);
        PushNote {
            instances,
            alert: (!alert.is_empty()).then_some(alert),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use connetto_core::codec::encode_note;

    #[test]
    fn a_note_holds_distinct_names_in_order_and_their_texts() {
        let mut content = WakeContent::default();
        content.add("b".to_owned(), Some("second".to_owned()));
        content.add("a".to_owned(), None);
        let mut pending = WakeContent::default();
        pending.add("b".to_owned(), Some("second".to_owned()));
        pending.add("c".to_owned(), Some("third".to_owned()));
        content.merge(pending);
        assert_eq!(
            content.note(),
            PushNote {
                instances: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
                alert: Some("second\nthird".to_owned()),
            }
        );
    }

    #[test]
    fn a_note_past_the_room_is_cut_within_the_padded_length() {
        let mut texts = WakeContent::default();
        texts.add("name".to_owned(), Some("\u{20ac}".repeat(2000)));
        let note = texts.note();
        assert!(note.alert.as_ref().is_some_and(|alert| !alert.is_empty()));
        assert!(encode_note(&note).expect("encodes").len() <= PUSH_NOTE_PADDED_LEN);

        let mut names = WakeContent::default();
        for index in 0..100 {
            names.add(format!("{index:0>300}"), Some("text".to_owned()));
        }
        let note = names.note();
        assert_eq!(note.instances.len(), 6);
        assert!(encode_note(&note).expect("encodes").len() <= PUSH_NOTE_PADDED_LEN);
    }
}
