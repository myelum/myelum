//! Work around three grammar ambiguities only after a failed Kotlin parse.
//! Every edit is length-preserving ASCII. Ranges, names, signatures, fingerprints
//! and output are always read from the original source, never the retry buffer.
use tree_sitter::Node;

pub fn retry_source(root: Node<'_>, src: &str) -> Option<String> {
    if !root.has_error() {
        return None;
    }
    let mut bytes = src.as_bytes().to_vec();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        let mut cursor = node.walk();
        let children = node.children(&mut cursor).filter(|child| child.has_error());
        let before = pending.len();
        pending.extend(children);
        if node.kind() == "class_body"
            && pending.len() == before
            && !node.is_missing()
            && let Some(end) = node.end_byte().checked_sub(2)
            && bytes.get(end..end + 2) == Some(b" }")
        {
            // The grammar insists on a final separator in inline class bodies.
            bytes[end] = b';';
        }
        if node.is_error() {
            let at = node.start_byte();
            // The error can start on the preceding assignment. Limit both the
            // backward and forward scans in case of many errors in a long line.
            if let Some(prefix) = src.get(..at) {
                let col = node.start_position().column;
                if col <= 4096
                    && let Some(line) = prefix.get(at - col..)
                {
                    let left = line.trim_end();
                    if src[at..].starts_with('=')
                        && let Some(previous) = left.strip_suffix("where")
                        && !previous.ends_with(|ch: char| ch.is_alphanumeric() || ch == '_')
                    {
                        bytes[at - col + left.len() - 1] = b'x';
                    }
                    if src[at..].starts_with('=') {
                        try_receiver(&mut bytes, at - col, left);
                    }
                }
                let tail = &src.as_bytes()[at..];
                if let Some(nl) = tail.iter().take(4096).position(|&b| b == b'\n') {
                    let next = at + nl + 1;
                    if let Some(eq) = src.as_bytes()[next..]
                        .iter()
                        .take(4096)
                        .position(|b| matches!(*b, b'=' | b'\n'))
                        && bytes[next + eq] == b'='
                    {
                        try_receiver(&mut bytes, next, src[next..next + eq].trim_end());
                    }
                }
            }
        }
    }
    (bytes != src.as_bytes())
        .then(|| String::from_utf8(bytes).ok())
        .flatten()
}

// A parenthesized method result used as an assignment receiver may be parsed
// as an argument list continuing the preceding statement. Only unwrap a single
// method call with simple arguments. Never change grouping for an expression.
fn try_receiver(bytes: &mut [u8], line_start: usize, left: &str) {
    let start = line_start + left.len() - left.trim_start().len();
    let left = left.trim_start();
    let Some((receiver, field)) = left.strip_prefix('(').and_then(|s| s.rsplit_once(").")) else {
        return;
    };
    let Some((method, args)) = receiver.strip_suffix(')').and_then(|s| s.split_once('(')) else {
        return;
    };
    if field.is_empty()
        || !field.chars().all(|c| c.is_alphanumeric() || c == '_')
        || !method.contains('.')
        || !method
            .chars()
            .all(|c| c.is_alphanumeric() || "_.<>".contains(c))
        || args.contains(['(', ')', '\n'])
    {
        return;
    }
    bytes[start] = b' ';
    bytes[start + 1 + receiver.len()] = b' ';
}
