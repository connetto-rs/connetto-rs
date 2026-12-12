//! `MessagePack` encode/decode and length-prefixed framing.
//!
//! The wire protocol layers responsibilities as follows.
//!
//! * `MessagePack` (`rmp-serde`) serialises [`ControlMessage`] and
//!   [`BulkMessage`] into byte payloads. Q2.1.
//! * A length-prefixed frame (`u32` big-endian header plus payload) wraps each
//!   payload for use over transports that lack their own message boundary
//!   (raw TCP, HTTP long-poll). §02 "Message Framing".
//! * `WebSocket` transports skip the framing header because the `WebSocket`
//!   protocol already delimits messages. Send the raw `MessagePack` payload
//!   directly.
//!
//! Compression discipline (Q2.5): control payloads are never compressed. Bulk
//! payloads carry `Zstd` bytes in their `*_zstd` fields. The codec never
//! touches that content, it just moves it.

use crate::{
    error::CodecError,
    messages::{BulkMessage, ControlMessage, push::PushNote},
};

/// Sensible ceiling for framed reads: 64 MiB. Individual servers can lower this
/// with the `_with_limit` variants when they know their traffic profile.
pub const DEFAULT_MAX_FRAME_LEN: usize = 64 * 1024 * 1024;

/// Header size for length-prefixed framing.
pub const FRAME_HEADER_LEN: usize = 4;

/// Wire tag prefixed to a control-plane frame on message-delimited
/// transports (`WebSocket` binary frames, browser or native alike).
pub const TAG_CONTROL: u8 = 0;
/// Wire tag prefixed to a bulk-plane frame on message-delimited transports.
pub const TAG_BULK: u8 = 1;

// ---------- MessagePack payload encoders ----------

/// Encode a control-plane message as a raw `MessagePack` payload (no framing).
///
/// Use this over transports that already delimit messages (`WebSocket` binary
/// frames).
///
/// # Errors
///
/// Returns `CodecError::Encode` when `rmp_serde` cannot serialize `message`.
pub fn encode_control(message: &ControlMessage) -> Result<Vec<u8>, CodecError> {
    Ok(rmp_serde::to_vec_named(message)?)
}

/// Decode a raw `MessagePack` payload as a control-plane message (no framing).
///
/// # Errors
///
/// Returns `CodecError::Decode` when `rmp_serde` cannot deserialize `payload` as a `ControlMessage`.
pub fn decode_control(payload: &[u8]) -> Result<ControlMessage, CodecError> {
    Ok(rmp_serde::from_slice(payload)?)
}

/// Encode a bulk-plane message as a raw `MessagePack` payload (no framing).
///
/// # Errors
///
/// Returns `CodecError::Encode` when `rmp_serde` cannot serialize `message`.
pub fn encode_bulk(message: &BulkMessage) -> Result<Vec<u8>, CodecError> {
    Ok(rmp_serde::to_vec_named(message)?)
}

/// Decode a raw `MessagePack` payload as a bulk-plane message (no framing).
///
/// # Errors
///
/// Returns `CodecError::Decode` when `rmp_serde` cannot deserialize `payload` as a `BulkMessage`.
pub fn decode_bulk(payload: &[u8]) -> Result<BulkMessage, CodecError> {
    Ok(rmp_serde::from_slice(payload)?)
}

/// Encode a push note as a raw `MessagePack` payload, the plaintext a push
/// seals.
///
/// # Errors
///
/// Returns `CodecError::Encode` when `rmp_serde` cannot serialize `note`.
pub fn encode_note(note: &PushNote) -> Result<Vec<u8>, CodecError> {
    Ok(rmp_serde::to_vec_named(note)?)
}

/// Decode a push's opened plaintext as a push note.
///
/// # Errors
///
/// Returns `CodecError::Decode` when `payload` is not a `PushNote`.
pub fn decode_note(payload: &[u8]) -> Result<PushNote, CodecError> {
    Ok(rmp_serde::from_slice(payload)?)
}

// ---------- Length-prefixed framing helpers ----------

/// Encode a control message with a `u32` big-endian length header.
///
/// The output is `[4 bytes: BE length][payload]`. Bytes returned to the caller
/// are ready to write directly to a byte-stream transport.
///
/// # Errors
///
/// Returns `CodecError::Encode` when `rmp_serde` cannot serialize `message`.
pub fn encode_control_framed(message: &ControlMessage) -> Result<Vec<u8>, CodecError> {
    let payload = encode_control(message)?;
    Ok(prepend_length(&payload))
}

/// Encode a bulk message with a `u32` big-endian length header.
///
/// # Errors
///
/// Returns `CodecError::Encode` when `rmp_serde` cannot serialize `message`.
pub fn encode_bulk_framed(message: &BulkMessage) -> Result<Vec<u8>, CodecError> {
    let payload = encode_bulk(message)?;
    Ok(prepend_length(&payload))
}

/// Decode a control message from a length-prefixed buffer.
///
/// On success returns the decoded message and the number of bytes consumed
/// (`4 + payload_len`). The caller can advance its buffer by that amount.
/// Fails cleanly on truncated headers, truncated payloads, or payloads larger
/// than [`DEFAULT_MAX_FRAME_LEN`].
///
/// # Errors
///
/// Returns `CodecError::FrameHeaderTruncated` when `buffer` is shorter than four bytes, `CodecError::FrameTooLarge` when the header length exceeds `DEFAULT_MAX_FRAME_LEN`, `CodecError::FrameTruncated` when the buffer ends before the payload completes, or `CodecError::Decode` when `rmp_serde` cannot deserialize the payload as a `ControlMessage`.
pub fn decode_control_framed(buffer: &[u8]) -> Result<(ControlMessage, usize), CodecError> {
    decode_control_framed_with_limit(buffer, DEFAULT_MAX_FRAME_LEN)
}

/// Decode a control message from a length-prefixed buffer with an explicit
/// upper bound on payload length.
///
/// # Errors
///
/// Returns `CodecError::FrameHeaderTruncated` when `buffer` is shorter than four bytes, `CodecError::FrameTooLarge` when the header length exceeds `limit`, `CodecError::FrameTruncated` when the buffer ends before the payload completes, or `CodecError::Decode` when `rmp_serde` cannot deserialize the payload as a `ControlMessage`.
pub fn decode_control_framed_with_limit(
    buffer: &[u8],
    limit: usize,
) -> Result<(ControlMessage, usize), CodecError> {
    let (payload, consumed) = split_framed(buffer, limit)?;
    let message = decode_control(payload)?;
    Ok((message, consumed))
}

/// Decode a bulk message from a length-prefixed buffer.
///
/// # Errors
///
/// Returns `CodecError::FrameHeaderTruncated` when `buffer` is shorter than four bytes, `CodecError::FrameTooLarge` when the header length exceeds `DEFAULT_MAX_FRAME_LEN`, `CodecError::FrameTruncated` when the buffer ends before the payload completes, or `CodecError::Decode` when `rmp_serde` cannot deserialize the payload as a `BulkMessage`.
pub fn decode_bulk_framed(buffer: &[u8]) -> Result<(BulkMessage, usize), CodecError> {
    decode_bulk_framed_with_limit(buffer, DEFAULT_MAX_FRAME_LEN)
}

/// Decode a bulk message from a length-prefixed buffer with an explicit
/// upper bound on payload length.
///
/// # Errors
///
/// Returns `CodecError::FrameHeaderTruncated` when `buffer` is shorter than four bytes, `CodecError::FrameTooLarge` when the header length exceeds `limit`, `CodecError::FrameTruncated` when the buffer ends before the payload completes, or `CodecError::Decode` when `rmp_serde` cannot deserialize the payload as a `BulkMessage`.
pub fn decode_bulk_framed_with_limit(
    buffer: &[u8],
    limit: usize,
) -> Result<(BulkMessage, usize), CodecError> {
    let (payload, consumed) = split_framed(buffer, limit)?;
    let message = decode_bulk(payload)?;
    Ok((message, consumed))
}

// ---------- Internals ----------

fn prepend_length(payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("payload length exceeds u32::MAX");
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn split_framed(buffer: &[u8], limit: usize) -> Result<(&[u8], usize), CodecError> {
    if buffer.len() < FRAME_HEADER_LEN {
        return Err(CodecError::FrameHeaderTruncated { got: buffer.len() });
    }
    let mut header = [0_u8; FRAME_HEADER_LEN];
    header.copy_from_slice(&buffer[..FRAME_HEADER_LEN]);
    let header_len = u32::from_be_bytes(header);
    let payload_len = header_len as usize;
    if payload_len > limit {
        return Err(CodecError::FrameTooLarge { header_len, limit });
    }
    let end = FRAME_HEADER_LEN + payload_len;
    if buffer.len() < end {
        return Err(CodecError::FrameTruncated {
            expected: header_len,
            got: buffer.len() - FRAME_HEADER_LEN,
        });
    }
    Ok((&buffer[FRAME_HEADER_LEN..end], end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cursor::Cursor,
        messages::{Handshake, HandshakeAck, WriterGrant},
        schema::SchemaVersion,
        version::PROTOCOL_VERSION,
    };

    fn sample_control() -> ControlMessage {
        ControlMessage::HandshakeAck(HandshakeAck {
            connection_id: "connection-abc".into(),
            session_token: "tok-abc".into(),
            resume_token: "resume-abc".into(),
            current_cursor: Cursor::new(vec![9, 8, 7]),
            schema_version: Some(SchemaVersion::from_hash(vec![0xab, 0xcd])),
            sunset_at_secs: None,
            courier: false,
            push: false,
            durable: false,
            initial_credits: 64,
            writer: Some(WriterGrant {
                number: 3,
                frontier: 7,
            }),
        })
    }

    #[test]
    fn payload_round_trip_matches() {
        let msg = sample_control();
        let bytes = encode_control(&msg).unwrap();
        let back = decode_control(&bytes).unwrap();
        assert_eq!(msg, back);
    }

    #[test]
    fn a_note_round_trips_and_other_bytes_are_refused() {
        let note = PushNote {
            instances: vec!["inbox".to_owned()],
            alert: Some("A new message".to_owned()),
        };
        assert_eq!(decode_note(&encode_note(&note).unwrap()).unwrap(), note);
        assert!(decode_note(&encode_control(&sample_control()).unwrap()).is_err());
        assert!(decode_note(&[0xc1]).is_err());
    }

    #[test]
    fn framed_round_trip_matches() {
        let msg = ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "client-a")
                .with_grant(crate::messages::Grant::new("user:alice"))
                .with_resume_token("prev"),
        );
        let framed = encode_control_framed(&msg).unwrap();
        assert!(framed.len() > FRAME_HEADER_LEN);
        let (back, consumed) = decode_control_framed(&framed).unwrap();
        assert_eq!(consumed, framed.len());
        assert_eq!(msg, back);
    }

    #[test]
    fn framed_decoder_advances_past_a_single_message() {
        let msg = sample_control();
        let framed = encode_control_framed(&msg).unwrap();
        // Append an unrelated tail. The decoder must stop exactly at the frame boundary.
        let mut buffer = framed.clone();
        buffer.extend_from_slice(&[0xff, 0xee, 0xdd]);
        let (_, consumed) = decode_control_framed(&buffer).unwrap();
        assert_eq!(consumed, framed.len());
    }

    #[test]
    fn framed_decoder_reports_truncated_header() {
        let err = decode_control_framed(&[1, 2, 3]).unwrap_err();
        assert!(matches!(err, CodecError::FrameHeaderTruncated { got: 3 }));
    }

    #[test]
    fn framed_decoder_reports_truncated_payload() {
        let msg = sample_control();
        let framed = encode_control_framed(&msg).unwrap();
        // Drop the last byte of the payload so the header outruns the buffer.
        let short = &framed[..framed.len() - 1];
        let err = decode_control_framed(short).unwrap_err();
        assert!(matches!(err, CodecError::FrameTruncated { .. }));
    }

    #[test]
    fn framed_decoder_enforces_limit() {
        let msg = sample_control();
        let framed = encode_control_framed(&msg).unwrap();
        let err = decode_control_framed_with_limit(&framed, 1).unwrap_err();
        assert!(matches!(err, CodecError::FrameTooLarge { limit: 1, .. }));
    }
}
