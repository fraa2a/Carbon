//! Framing over a Tokio stream. Keep one reader per connection.

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::{FrameError, MAX_FRAME_BYTES, decode_frame, encode_frame};

#[derive(Debug, thiserror::Error)]
pub enum IoError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("pipe error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Default)]
pub struct FrameReader {
    line: Vec<u8>,
}

impl FrameReader {
    /// Cancellation safe: the only suspension point precedes both extending
    /// the connection's buffer and consuming the corresponding bytes.
    pub async fn read<T: DeserializeOwned>(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> Result<Option<T>, IoError> {
        loop {
            let bytes = reader.fill_buf().await?;
            if bytes.is_empty() {
                if self.line.is_empty() {
                    return Ok(None);
                }
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            let end = bytes.iter().position(|b| *b == b'\n');
            let count = end.map_or(bytes.len(), |i| i + 1);
            let len = self.line.len() + count;
            if len > MAX_FRAME_BYTES || (len == MAX_FRAME_BYTES && end.is_none()) {
                return Err(FrameError::TooLarge(len).into());
            }
            self.line.extend_from_slice(&bytes[..count]);
            reader.consume(count);
            if end.is_some() {
                let text = std::str::from_utf8(&self.line)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                let message = decode_frame(text)?;
                self.line.clear();
                return Ok(Some(message));
            }
        }
    }
}

pub async fn write_frame<T, W>(writer: &mut W, message: &T) -> Result<(), IoError>
where
    T: Serialize,
    W: AsyncWrite + Unpin,
{
    writer.write_all(&encode_frame(message)?).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{BufReader, duplex};

    #[tokio::test]
    async fn cancellation_preserves_partial_frames_and_boundaries() {
        let (mut writer, stream) = duplex(64);
        let mut reader = BufReader::new(stream);
        let mut frames = FrameReader::default();
        writer.write_all(b"\"par").await.unwrap();
        tokio::select! {
            biased;
            _ = frames.read::<String>(&mut reader) => panic!("not complete"),
            _ = std::future::ready(()) => {}
        }
        writer.write_all(b"tial\"\n\"next\"\n").await.unwrap();
        drop(writer);
        for expected in [Some("partial"), Some("next"), None] {
            assert_eq!(frames.read::<String>(&mut reader).await.unwrap().as_deref(), expected);
        }
    }

    #[tokio::test]
    async fn eof_and_limit_are_distinct_errors() {
        let mut frames = FrameReader::default();
        let data = vec![b' '; MAX_FRAME_BYTES];
        assert!(matches!(
            frames.read::<String>(&mut &data[..]).await,
            Err(IoError::Frame(FrameError::TooLarge(_)))
        ));
        let mut frames = FrameReader::default();
        assert!(
            matches!(frames.read::<String>(&mut &b"\"hello"[..]).await, Err(IoError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
        );
    }
}
