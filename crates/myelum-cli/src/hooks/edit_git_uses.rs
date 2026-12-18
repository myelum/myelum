//! Exact byte-streaming GitHub Actions `uses:` pin validator across >256 KiB split lines.

/// Streams non-overlapping bytes of a single physical workflow line to validate `@<40-hex>`
/// pinning identically to `guard_antibodies::screen_workflow_unit` across arbitrary splits.
#[derive(Default)]
pub(crate) enum UsesTracker {
    #[default]
    LeadingWs,
    LeadingWord {
        buf: [u8; 8],
        len: u8,
    },
    TargetStart,
    LeadingQuotes,
    QuotesThenWs,
    TargetPrefix {
        buf: [u8; 9],
        len: u8,
    },
    TargetBody,
    GitRef {
        hex_len: u8,
        bad: bool,
        trail_quotes: bool,
        trail_ws: bool,
    },
    FinishedRef {
        unpinned: bool,
    },
    ExemptOrNotUses,
}

impl UsesTracker {
    pub(crate) fn suppress_raw_uses(&self) -> bool {
        !matches!(
            self,
            Self::LeadingWs | Self::LeadingWord { .. } | Self::ExemptOrNotUses
        )
    }

    pub(crate) fn is_unpinned(&self) -> bool {
        match *self {
            Self::FinishedRef { unpinned } => unpinned,
            Self::GitRef { hex_len, bad, .. } => bad || hex_len != 40,
            Self::TargetPrefix { .. } | Self::TargetBody => true,
            Self::LeadingWs
            | Self::LeadingWord { .. }
            | Self::TargetStart
            | Self::LeadingQuotes
            | Self::QuotesThenWs
            | Self::ExemptOrNotUses => false,
        }
    }

    pub(crate) fn feed_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.step(b);
        }
    }

    fn step(&mut self, b: u8) {
        match self {
            Self::LeadingWs if !b.is_ascii_whitespace() => self.start_leading_word(b),
            Self::LeadingWord { buf, len } => {
                if usize::from(*len) < buf.len() {
                    buf[usize::from(*len)] = b;
                    *len += 1;
                }
                self.check_leading_word();
            }
            Self::TargetStart => self.step_target_start(b),
            Self::LeadingQuotes => self.step_leading_quotes(b),
            Self::QuotesThenWs => self.step_quotes_then_ws(b),
            Self::TargetPrefix { .. } => self.step_target_prefix(b),
            Self::TargetBody if b == b'#' => *self = Self::FinishedRef { unpinned: true },
            Self::TargetBody if b == b'@' => *self = Self::new_git_ref(),
            Self::GitRef { .. } => self.step_git_ref(b),
            Self::LeadingWs
            | Self::TargetBody
            | Self::FinishedRef { .. }
            | Self::ExemptOrNotUses => {}
        }
    }

    fn start_leading_word(&mut self, b: u8) {
        let mut buf = [0u8; 8];
        buf[0] = b;
        *self = Self::LeadingWord { buf, len: 1 };
        self.check_leading_word();
    }

    fn step_target_start(&mut self, b: u8) {
        if b == b'#' {
            *self = Self::ExemptOrNotUses;
        } else if b.is_ascii_whitespace() {
            // stay in TargetStart
        } else if b == b'\'' || b == b'"' {
            *self = Self::LeadingQuotes;
        } else if b == b'@' {
            *self = Self::new_git_ref();
        } else {
            let mut buf = [0u8; 9];
            buf[0] = b;
            *self = Self::TargetPrefix { buf, len: 1 };
        }
    }

    fn step_leading_quotes(&mut self, b: u8) {
        if b == b'#' {
            *self = Self::ExemptOrNotUses;
        } else if b == b'@' {
            *self = Self::new_git_ref();
        } else if b.is_ascii_whitespace() {
            *self = Self::QuotesThenWs;
        } else if b != b'\'' && b != b'"' {
            let mut buf = [0u8; 9];
            buf[0] = b;
            *self = Self::TargetPrefix { buf, len: 1 };
        }
    }

    fn step_quotes_then_ws(&mut self, b: u8) {
        if b == b'#' {
            *self = Self::ExemptOrNotUses;
        } else if b == b'@' {
            *self = Self::new_git_ref();
        } else if !b.is_ascii_whitespace() {
            *self = Self::TargetBody;
        }
    }

    fn step_target_prefix(&mut self, b: u8) {
        let Self::TargetPrefix { buf, len } = self else {
            return;
        };
        if b == b'#' {
            let s = &buf[..usize::from(*len)];
            *self = if s.starts_with(b"./") || s.starts_with(b"docker://") {
                Self::ExemptOrNotUses
            } else {
                Self::FinishedRef { unpinned: true }
            };
            return;
        }
        if b == b'@' {
            let s = &buf[..usize::from(*len)];
            *self = if s.starts_with(b"./") || s.starts_with(b"docker://") {
                Self::ExemptOrNotUses
            } else {
                Self::new_git_ref()
            };
            return;
        }
        buf[usize::from(*len)] = b;
        *len += 1;
        let s = &buf[..usize::from(*len)];
        if s == b"./" || s == b"docker://" {
            *self = Self::ExemptOrNotUses;
        } else if usize::from(*len) == buf.len() {
            *self = Self::TargetBody;
        }
    }

    fn step_git_ref(&mut self, b: u8) {
        let Self::GitRef {
            hex_len,
            bad,
            trail_quotes,
            trail_ws,
        } = self
        else {
            return;
        };
        if b == b'#' {
            *self = Self::FinishedRef {
                unpinned: *bad || *hex_len != 40,
            };
        } else if b.is_ascii_whitespace() {
            *trail_ws = true;
        } else if b == b'\'' || b == b'"' {
            *bad |= *trail_ws;
            *trail_quotes = true;
        } else if *trail_ws || *trail_quotes || !b.is_ascii_hexdigit() {
            *bad = true;
        } else {
            *hex_len = hex_len.saturating_add(1).min(41);
        }
    }

    fn new_git_ref() -> Self {
        Self::GitRef {
            hex_len: 0,
            bad: false,
            trail_quotes: false,
            trail_ws: false,
        }
    }

    fn check_leading_word(&mut self) {
        let Self::LeadingWord { buf, len } = *self else {
            return;
        };
        let s = &buf[..usize::from(len)];
        if s == b"uses:" || s == b"- uses:" {
            *self = Self::TargetStart;
        } else if !b"uses:".starts_with(s) && !b"- uses:".starts_with(s) {
            *self = Self::ExemptOrNotUses;
        }
    }
}

pub(crate) fn starts_with_shell_word(trimmed: &str) -> bool {
    let word = trimmed
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/')))
        .next()
        .unwrap_or("");
    let base = word.rsplit('/').next().unwrap_or(word);
    ["sh", "bash", "zsh", "dash"]
        .iter()
        .any(|s| base.eq_ignore_ascii_case(s))
}

pub(crate) fn has_pipe_to_shell(raw: &str) -> bool {
    let mut rest = raw;
    while let Some(pos) = rest.find('|') {
        rest = &rest[pos + 1..];
        if starts_with_shell_word(rest.trim_start()) {
            return true;
        }
    }
    false
}
