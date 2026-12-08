//! One JSON object per line. Both sides use these two functions so the
//! framing rules live in a single place.

use serde::{Serialize, de::DeserializeOwned};

/// A frame larger than this is rejected, so a broken or hostile peer cannot
/// make the other side buffer without limit.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame is {0} bytes, the limit is {MAX_FRAME_BYTES}")]
    TooLarge(usize),
    #[error("frame is not valid JSON for this message: {0}")]
    Json(#[from] serde_json::Error),
}

/// Serializes a message and appends the newline that ends the frame.
pub fn encode_frame<T: Serialize>(message: &T) -> Result<Vec<u8>, FrameError> {
    let mut bytes = serde_json::to_vec(message)?;
    if bytes.len() >= MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(bytes.len()));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// Parses one line, with or without its trailing newline.
pub fn decode_frame<T: DeserializeOwned>(line: &str) -> Result<T, FrameError> {
    if line.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(line.len()));
    }
    Ok(serde_json::from_str(line.trim_end())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClientMessage, Outcome, ProtoError, Request, ServerMessage};

    #[test]
    fn request_wire_shape_is_stable() {
        // Other front ends hard-code this shape, so a change here must be deliberate.
        let line = r#"{"id":7,"request":{"type":"get_status"}}"#;
        let parsed: ClientMessage = decode_frame(line).unwrap();
        assert_eq!(parsed, ClientMessage { id: 7, request: Request::GetStatus });
        assert_eq!(encode_frame(&parsed).unwrap(), format!("{line}\n").into_bytes());
    }

    #[test]
    fn error_reply_round_trips() {
        let reply = ServerMessage::Reply {
            id: 3,
            outcome: Outcome::Error(ProtoError::VersionMismatch("service speaks 1".into())),
        };
        let bytes = encode_frame(&reply).unwrap();
        let back: ServerMessage = decode_frame(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(back, reply);
    }

    #[test]
    fn rejects_oversized_and_malformed_frames() {
        let huge = "x".repeat(MAX_FRAME_BYTES + 1);
        assert!(matches!(decode_frame::<ClientMessage>(&huge), Err(FrameError::TooLarge(_))));
        assert!(matches!(decode_frame::<ClientMessage>("{nope"), Err(FrameError::Json(_))));
    }
}
