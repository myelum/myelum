//! Bounded, single-pass reads across files and inclusive line intervals.

use clap::{Args, value_parser};
use std::{
    fs,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    str::FromStr,
    time::Instant,
};

/// Separate limits apply to each output stream.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub bytes: usize,
    pub lines: usize,
}

/// A bounded prefix; extra input is discarded without growing memory.
pub(crate) struct Capture {
    pub data: Vec<u8>,
    pub truncated: bool,
    left: Limits,
}

impl Capture {
    pub fn new(left: Limits) -> Self {
        Self {
            data: Vec::new(),
            truncated: false,
            left,
        }
    }

    /// Keep a byte and line prefix, marking truncation only on excess data.
    pub fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.left.bytes == 0 || self.left.lines == 0 {
            self.truncated = true;
            return;
        }
        let len = data.len().min(self.left.bytes);
        let mut end = 0;
        while end < len && self.left.lines > 0 {
            self.left.lines -= usize::from(data[end] == b'\n');
            end += 1;
        }
        self.data.extend_from_slice(&data[..end]);
        self.left.bytes -= end;
        self.truncated |= end < data.len();
    }

    pub fn remaining(&self) -> Limits {
        self.left
    }
}

const READ_BUF_CAPACITY: usize = 64 * 1024;

/// The same set of intervals applies to each file, under one shared output budget.
#[derive(Args)]
pub(crate) struct ReadArgs {
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[arg(long, value_parser = value_parser!(u64).range(1..=1_000_000_000))]
    from: Option<u64>,
    #[arg(long, value_parser = value_parser!(u64).range(1..=1_000_000_000))]
    to: Option<u64>,
    /// Inclusive START:END interval; repeat to select more lines.
    #[arg(long = "range", conflicts_with_all = ["from", "to"])]
    ranges: Vec<Interval>,
}

#[derive(Clone, Copy)]
struct Interval {
    start: u64,
    end: u64,
}

impl FromStr for Interval {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let error = "expected START:END with 1 <= START <= END <= 1000000000";
        let (start, end) = text.split_once(':').ok_or(error)?;
        let start = start.parse().map_err(|_| error)?;
        let end = end.parse().map_err(|_| error)?;
        if start == 0 || start > end || end > 1_000_000_000 {
            return Err(error);
        }
        Ok(Self { start, end })
    }
}

/// Return numbered ranges in file order with no duplicate lines, even for overlapping ranges.
pub(crate) fn run(args: &ReadArgs, limits: Limits, deadline: Instant) -> io::Result<Capture> {
    let ranges = normalize_ranges(args)?;
    let mut out = Capture::new(limits);
    if args.paths.len() == 1 {
        check_deadline(deadline)?;
        let file = open_regular(&args.paths[0])?;
        read_ranges(
            &mut BufReader::with_capacity(READ_BUF_CAPACITY, file),
            &ranges,
            deadline,
            &mut out,
        )?;
        return Ok(out);
    }
    // Validate every path up front without holding multiple descriptors open at once,
    // so truncation never hides an invalid trailing path and low RLIMIT_NOFILE never hits EMFILE.
    for path in &args.paths {
        check_deadline(deadline)?;
        drop(open_regular(path)?);
    }
    for path in &args.paths {
        if out.truncated {
            break;
        }
        if !push_file_header(path, &mut out) {
            break;
        }
        let file = open_regular(path)?;
        read_ranges(
            &mut BufReader::with_capacity(READ_BUF_CAPACITY, file),
            &ranges,
            deadline,
            &mut out,
        )?;
    }
    Ok(out)
}

fn normalize_ranges(args: &ReadArgs) -> io::Result<Vec<Interval>> {
    let mut ranges = args.ranges.clone();
    if ranges.is_empty() {
        let start = args.from.unwrap_or(1);
        let end = args.to.unwrap_or(u64::MAX);
        if start > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--to must be at least --from",
            ));
        }
        ranges.push(Interval { start, end });
    }
    ranges.sort_unstable_by_key(|range| range.start);
    Ok(ranges)
}

fn push_file_header(path: &Path, out: &mut Capture) -> bool {
    // Do not mutate the prior file with a synthetic newline if the next header cannot start.
    if out.data.last().is_some_and(|byte| *byte != b'\n') {
        let left = out.remaining();
        if left.bytes <= 1 || left.lines <= 1 {
            out.truncated = true;
            return false;
        }
        out.push(b"\n");
    }
    let label: String = path
        .to_string_lossy()
        .chars()
        .flat_map(char::escape_debug)
        .collect();
    out.push(format!("== {label} ==\n").as_bytes());
    !out.truncated
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "read timed out"));
    }
    Ok(())
}

fn read_ranges(
    input: &mut impl BufRead,
    ranges: &[Interval],
    deadline: Instant,
    out: &mut Capture,
) -> io::Result<()> {
    let mut line = 1u64;
    let mut at_start = true;
    let mut index = 0usize;
    let mut prefix = Vec::with_capacity(24);
    while !out.truncated {
        while ranges.get(index).is_some_and(|range| range.end < line) {
            index += 1;
        }
        let Some(range) = ranges.get(index) else {
            break;
        };
        check_deadline(deadline)?;
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        if line < range.start {
            let (consumed, skipped, ended_line) = skip_newlines(chunk, range.start - line);
            line += skipped;
            at_start = ended_line;
            input.consume(consumed);
            continue;
        }
        let consumed =
            emit_matching_chunk(chunk, range.end, &mut line, &mut at_start, &mut prefix, out);
        input.consume(consumed);
    }
    Ok(())
}

fn count_newlines(chunk: &[u8]) -> usize {
    chunk.iter().filter(|&&byte| byte == b'\n').count()
}

fn skip_newlines(chunk: &[u8], need: u64) -> (usize, u64, bool) {
    let total = count_newlines(chunk) as u64;
    if total < need {
        return (chunk.len(), total, chunk.last() == Some(&b'\n'));
    }
    let mut seen = 0u64;
    for (offset, &byte) in chunk.iter().enumerate() {
        if byte == b'\n' {
            seen += 1;
            if seen == need {
                return (offset + 1, seen, true);
            }
        }
    }
    unreachable!("total >= need guarantees finding the target newline")
}

fn emit_matching_chunk(
    chunk: &[u8],
    range_end: u64,
    line: &mut u64,
    at_start: &mut bool,
    prefix: &mut Vec<u8>,
    out: &mut Capture,
) -> usize {
    let mut pos = 0;
    while pos < chunk.len() && *line <= range_end && !out.truncated {
        let rest = &chunk[pos..];
        let newline = rest.iter().position(|byte| *byte == b'\n');
        let len = newline.map_or(rest.len(), |position| position + 1);
        if *at_start {
            prefix.clear();
            let _ = write!(prefix, "{line}: ");
            out.push(prefix);
        }
        out.push(&rest[..len]);
        *at_start = newline.is_some();
        *line += u64::from(*at_start);
        pos += len;
    }
    pos
}

/// Open a regular file and recheck the descriptor before passing it to a reader or backend.
pub(crate) fn open_regular(path: &Path) -> io::Result<fs::File> {
    let label = myelum_core::safe_path_label(path);
    let with_path = |error: io::Error| io::Error::new(error.kind(), format!("{label}: {error}"));
    let not_regular = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label}: input must be a regular file"),
        )
    };
    if !path.metadata().map_err(with_path)?.is_file() {
        return Err(not_regular());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Avoid blocking on a FIFO swapped in after the metadata check.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path).map_err(with_path)?;
    if !file.metadata().map_err(with_path)?.is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, time::Duration};

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0
        }

        fn range(&mut self, upper: usize) -> usize {
            ((self.next() >> 32) as usize) % upper
        }
    }

    /// Independent reference oracle (does not call production `Capture`).
    fn oracle_read_single(content: &[u8], ranges: &[Interval], limits: Limits) -> (Vec<u8>, bool) {
        let mut selected = Vec::new();
        let mut line_no = 1u64;
        let mut start = 0usize;
        while start < content.len() {
            let end = content[start..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(content.len(), |pos| start + pos + 1);
            if ranges
                .iter()
                .any(|r| r.start <= line_no && line_no <= r.end)
            {
                selected.extend_from_slice(format!("{line_no}: ").as_bytes());
                selected.extend_from_slice(&content[start..end]);
            }
            line_no += 1;
            start = end;
        }
        if limits.bytes == 0 || limits.lines == 0 {
            return (Vec::new(), !selected.is_empty());
        }
        let mut kept = Vec::new();
        let mut newlines = 0usize;
        for &byte in &selected {
            if kept.len() == limits.bytes || newlines == limits.lines {
                return (kept, true);
            }
            kept.push(byte);
            if byte == b'\n' {
                newlines += 1;
            }
        }
        (kept, false)
    }

    #[test]
    fn range_read_matches_oracle_across_reordered_overlapping_intervals_and_buffer_sizes() {
        let mut rng = Lcg(0x5EED_DEAD_0003);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut crlf_cases = 0usize;
        let mut trailing_nl_cases = 0usize;
        let mut missing_nl_cases = 0usize;

        for case in 0..1_000 {
            let line_count = rng.range(18);
            let mut content = Vec::new();
            let mut has_crlf = false;
            for i in 0..line_count {
                let len = rng.range(16);
                for _ in 0..len {
                    content.push(b'a' + (rng.range(26) as u8));
                }
                if i + 1 < line_count || rng.range(2) == 0 {
                    if rng.range(4) == 0 {
                        content.push(b'\r');
                        has_crlf = true;
                    }
                    content.push(b'\n');
                }
            }
            if has_crlf {
                crlf_cases += 1;
            }
            if !content.is_empty() {
                if content.ends_with(b"\n") {
                    trailing_nl_cases += 1;
                } else {
                    missing_nl_cases += 1;
                }
            }
            let num_ranges = 1 + rng.range(5);
            let mut ranges = Vec::with_capacity(num_ranges);
            for _ in 0..num_ranges {
                let s = 1 + (rng.range(22) as u64);
                let e = s + (rng.range(8) as u64);
                ranges.push(Interval { start: s, end: e });
            }
            let limits = Limits {
                bytes: 1 + rng.range(128),
                lines: 1 + rng.range(20),
            };
            let buf_cap = 1 + rng.range(64);
            let (expected_data, expected_truncated) = oracle_read_single(&content, &ranges, limits);

            let mut sorted = ranges.clone();
            sorted.sort_unstable_by_key(|r| r.start);
            let mut out = Capture::new(limits);
            read_ranges(
                &mut BufReader::with_capacity(buf_cap, Cursor::new(&content)),
                &sorted,
                deadline,
                &mut out,
            )
            .unwrap();
            assert_eq!(
                out.data, expected_data,
                "case {case} data mismatch (buf_cap={buf_cap})"
            );
            assert_eq!(
                out.truncated, expected_truncated,
                "case {case} truncated mismatch (buf_cap={buf_cap})"
            );
        }
        assert!(crlf_cases > 100, "expected CRLF coverage, got {crlf_cases}");
        assert!(
            trailing_nl_cases > 100,
            "expected trailing newline coverage, got {trailing_nl_cases}"
        );
        assert!(
            missing_nl_cases > 100,
            "expected missing trailing newline coverage, got {missing_nl_cases}"
        );
    }

    #[test]
    fn multi_file_read_never_adds_synthetic_newline_before_immediate_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, "hi").unwrap();
        fs::write(&b, "there\n").unwrap();

        let args = ReadArgs {
            paths: vec![a.clone(), b.clone()],
            from: None,
            to: None,
            ranges: Vec::new(),
        };
        let cap = run(
            &args,
            Limits {
                bytes: 1024,
                lines: 2,
            },
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(cap.data).unwrap(),
            format!("== {} ==\n1: hi", a.display())
        );
        assert!(cap.truncated);
    }

    #[test]
    fn multi_file_read_reports_missing_trailing_path_even_when_earlier_file_truncates() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let missing = dir.path().join("missing.txt");
        fs::write(&a, "one\ntwo\nthree\n").unwrap();

        let args = ReadArgs {
            paths: vec![a, missing.clone()],
            from: None,
            to: None,
            ranges: Vec::new(),
        };
        let error = match run(
            &args,
            Limits {
                bytes: 1024,
                lines: 1,
            },
            Instant::now() + Duration::from_secs(5),
        ) {
            Ok(_) => panic!("expected error for missing trailing path"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            error.to_string().contains("missing.txt"),
            "missing path context in error: {error}"
        );
    }

    #[test]
    fn byte_limit_tracks_exact_boundaries_across_chunks() {
        for (input, clipped) in [
            (b"123".as_slice(), false),
            (b"1234", false),
            (b"12345", true),
        ] {
            let mut out = Capture::new(Limits { bytes: 4, lines: 2 });
            for chunk in input.chunks(2) {
                out.push(chunk);
            }
            assert_eq!(out.data, input[..input.len().min(4)]);
            assert_eq!(out.truncated, clipped);
        }
    }

    fn oracle_prefix(input: &[u8], limits: Limits) -> (Vec<u8>, bool) {
        if limits.bytes == 0 || limits.lines == 0 {
            return (Vec::new(), !input.is_empty());
        }
        let mut kept = Vec::new();
        let mut newlines = 0usize;
        for &byte in input {
            if kept.len() == limits.bytes || newlines == limits.lines {
                return (kept, true);
            }
            kept.push(byte);
            if byte == b'\n' {
                newlines += 1;
            }
        }
        (kept, false)
    }

    #[test]
    fn prefix_capture_matches_oracle_across_arbitrary_streams_and_chunks() {
        let mut rng = Lcg(0x5EED_CAFE_0001);
        for case in 0..2_000 {
            let len = rng.range(160);
            let mut stream = Vec::with_capacity(len);
            for _ in 0..len {
                let roll = rng.range(8);
                let byte = match roll {
                    0..=2 => b'\n',
                    3 => b'\r',
                    4 => 0,
                    _ => b'a' + (rng.range(26) as u8),
                };
                stream.push(byte);
            }
            let limits = Limits {
                bytes: rng.range(64),
                lines: rng.range(16),
            };
            let (expected_data, expected_truncated) = oracle_prefix(&stream, limits);

            let mut whole = Capture::new(limits);
            whole.push(&stream);
            assert_eq!(whole.data, expected_data, "case {case} whole data mismatch");
            assert_eq!(
                whole.truncated, expected_truncated,
                "case {case} whole truncated mismatch"
            );

            let mut chunked = Capture::new(limits);
            let mut pos = 0;
            while pos < stream.len() {
                let take = rng.range(12).min(stream.len() - pos);
                chunked.push(&stream[pos..pos + take]);
                pos += take;
            }
            chunked.push(b"");
            assert_eq!(
                chunked.data, expected_data,
                "case {case} chunked data mismatch"
            );
            assert_eq!(
                chunked.truncated, expected_truncated,
                "case {case} chunked truncated mismatch"
            );
        }
    }
}
