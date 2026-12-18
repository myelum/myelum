//! Local binary framing for long-lived counters. Each message is an independent
//! UTF-8 string. Only the encoding identifier and counts are returned.
use myelum_core::tokens::Tokenizer;
use std::io::{self, Read, Write};

const MAX_FRAME: usize = 4 * 1024 * 1024;

pub(super) fn serve(codec: Tokenizer) -> io::Result<()> {
    codec
        .ensure_available()
        .map_err(|err| io::Error::other(err.to_string()))?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    writeln!(output, "{}/1", codec.name())?;
    output.flush()?;
    let mut header = [0; 4];
    let mut buffer = Vec::new();
    while input.read(&mut header[..1])? != 0 {
        input.read_exact(&mut header[1..])?;
        let size = u32::from_le_bytes(header) as usize;
        if size > MAX_FRAME {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        buffer.resize(size, 0);
        input.read_exact(&mut buffer)?;
        let count = std::str::from_utf8(&buffer)
            .map(|text| codec.count(text) as u32)
            .unwrap_or(u32::MAX);
        buffer.fill(0);
        output.write_all(&count.to_le_bytes())?;
        output.flush()?;
    }
    Ok(())
}
