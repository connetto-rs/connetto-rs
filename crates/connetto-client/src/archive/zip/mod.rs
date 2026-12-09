pub(super) mod read;
pub(super) mod write;

use crate::ClientError;

use super::{
    LOCAL_ROWS, MANIFEST, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS_BYTES, PEER_CURSORS, PEER_ENTRIES,
    PENDING, SYNCED_ROWS,
};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest<'a> {
    pub(super) format: String,
    pub(super) version: u32,
    pub(super) scope: String,
    pub(super) schema_fingerprint: String,
    pub(super) major: Option<connetto_core::Major>,
    #[serde(default)]
    pub(super) account: Option<rosetta_uuid::Uuid>,
    #[serde(default)]
    pub(super) derived_marks: std::borrow::Cow<'a, [(connetto_core::messages::WriterRef, u64)]>,
    pub(super) compression: String,
    pub(super) note: String,
    pub(super) entries: Vec<Entry>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub(super) kind: String,
    pub(super) path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) encoding: Option<String>,
}

/// Validate that `path` is a safe relative archive path and not a reserved name.
pub(super) fn validate_attachment_path(
    path: &str,
    error: fn(String) -> ClientError,
) -> Result<(), ClientError> {
    let reserved = [
        MANIFEST,
        SYNCED_ROWS,
        LOCAL_ROWS,
        PENDING,
        super::HELD_OVERLAYS,
        PEER_ENTRIES,
        PEER_CURSORS,
    ];
    let valid = !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !reserved.contains(&path)
        && path
            .split('/')
            .all(|component| !matches!(component, "" | "." | ".."));
    if valid {
        Ok(())
    } else {
        Err(error(format!(
            "the archive attachment path {path:?} is not a safe relative path"
        )))
    }
}

pub(super) fn checked_attachment_total(
    path: &str,
    size: u64,
    total: u64,
    error: fn(String) -> ClientError,
) -> Result<u64, ClientError> {
    if size > MAX_ATTACHMENT_BYTES {
        return Err(error(format!(
            "archive attachment {path} is {size} bytes, above the {MAX_ATTACHMENT_BYTES}-byte limit"
        )));
    }
    total
        .checked_add(size)
        .filter(|total| *total <= MAX_ATTACHMENTS_BYTES)
        .ok_or_else(|| {
            error(format!(
                "archive attachments exceed the {MAX_ATTACHMENTS_BYTES}-byte aggregate limit"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::super::ArchivedEntry;
    use super::super::{MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS_BYTES};
    use super::checked_attachment_total;
    use super::read::decode_pending;
    use super::write::encode_pending;
    use crate::ClientError;
    use connetto_core::messages::WriterRef;

    /// One entry the framing tests name, with the bytes it carries, captured
    /// under major 1.
    fn entry(seq: u64, changeset: &[u8]) -> ArchivedEntry {
        ArchivedEntry {
            writer: WriterRef::Number(0),
            seq,
            hash: [0u8; 32],
            major: connetto_core::Major::new(1),
            changeset: changeset.to_vec(),
            derived: Vec::new(),
            overlay: Vec::new(),
            local_changeset: None,
            secret: None,
            provenance: None,
        }
    }

    /// The queue's framing carries every record, in order, whatever the bytes
    /// inside one look like.
    #[test]
    fn the_queue_framing_round_trips() {
        let records = vec![
            entry(1, &[0u8, 1, 2]),
            entry(2, &[]),
            entry(3, &[255u8; 300]),
        ];
        let encoded = encode_pending(&records);
        assert_eq!(
            decode_pending(&encoded, super::super::VERSION).expect("decode"),
            records
        );
    }

    /// A truncated queue entry is refused rather than read as a shorter one.
    #[test]
    fn a_truncated_queue_entry_is_refused() {
        let encoded = encode_pending(&[entry(1, &[1u8, 2, 3])]);
        assert!(decode_pending(&encoded[..encoded.len() - 1], super::super::VERSION).is_err());
    }

    #[test]
    fn derived_changesets_round_trip_independently() {
        let mut first = entry(1, &[1, 2]);
        first.derived = vec![3, 4, 5];
        first.overlay = vec![8, 9, 10];
        first.local_changeset = Some(vec![6, 7]);
        let records = vec![first, entry(2, &[])];
        let encoded = encode_pending(&records);
        assert_eq!(
            decode_pending(&encoded, super::super::VERSION).expect("decode"),
            records
        );
    }

    #[test]
    fn version_eight_entries_have_no_derived_changeset() {
        let record = entry(1, &[1, 2]);
        let mut encoded = encode_pending(std::slice::from_ref(&record));
        encoded.truncate(encoded.len() - 17);
        assert_eq!(
            decode_pending(&encoded, 8).expect("legacy queue"),
            vec![record]
        );
    }

    #[test]
    fn empty_local_capture_is_distinct_from_upload_fallback() {
        let mut overlay_only = entry(1, &[7, 8]);
        overlay_only.local_changeset = Some(Vec::new());
        let records = vec![overlay_only, entry(2, &[9])];
        let bytes = encode_pending(&records);
        assert_eq!(
            decode_pending(&bytes, super::super::VERSION).expect("local captures"),
            records,
        );
    }

    #[test]
    fn truncated_derived_changesets_are_refused() {
        let mut record = entry(1, &[]);
        record.derived = vec![4, 5, 6];
        let mut encoded = encode_pending(&[record]);
        while encoded.pop().is_some() {
            assert!(decode_pending(&encoded, super::super::VERSION).is_err());
        }
    }

    #[test]
    fn attachment_size_limits_apply_to_export_and_import() {
        let oversized = checked_attachment_total(
            "content/chunks/oversized",
            MAX_ATTACHMENT_BYTES + 1,
            0,
            ClientError::Export,
        )
        .expect_err("oversized export attachment");
        assert!(oversized.to_string().contains("above"));

        let aggregate = checked_attachment_total(
            "content/chunks/last",
            1,
            MAX_ATTACHMENTS_BYTES,
            ClientError::Import,
        )
        .expect_err("oversized import aggregate");
        assert!(aggregate.to_string().contains("aggregate"));
    }
}
