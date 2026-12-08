//! Reading and writing frames over a tokio stream (feature `io`).

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{FrameError, MAX_FRAME_BYTES, decode_frame, encode_frame};

#[derive(Debug, thiserror::Error)]
pub enum IoError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("pipe error: {0}")]
    Io(#[from] std::io::Error),
}

/// Reads the next frame. `Ok(None)` means the peer closed the connection.
pub async fn read_frame<T, R>(reader: &mut R) -> Result<Option<T>, IoError>
where
    T: DeserializeOwned,
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    let read = reader
        .take(MAX_FRAME_BYTES as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if line.last() != Some(&b'\n') {
        if line.len() > MAX_FRAME_BYTES {
            return Err(FrameError::TooLarge(line.len()).into());
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "connection closed in the middle of a frame",
        )
        .into());
    }
    let text = std::str::from_utf8(&line).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
    })?;
    Ok(Some(decode_frame(text)?))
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
