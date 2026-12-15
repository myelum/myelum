//! Shared deterministic HTTP/1.1 mock request helpers for `reflex` integration tests.

use std::io::{self, BufRead, Read};

use serde_json::{Value, json};

pub struct HttpRequest {
    pub headers: String,
    pub body: Vec<u8>,
    pub content_length: Option<usize>,
}

impl HttpRequest {
    #[allow(dead_code)]
    pub fn raw_lossy(&self) -> String {
        format!("{}{}", self.headers, String::from_utf8_lossy(&self.body))
    }
}

/// Reads a complete HTTP/1.1 header block and its full `Content-Length` body.
pub fn read_http_request(request: &mut impl BufRead) -> HttpRequest {
    let mut headers = String::new();
    let mut line = String::new();
    let mut content_length = None;
    loop {
        line.clear();
        assert_ne!(
            request.read_line(&mut line).expect("read HTTP header"),
            0,
            "unexpected EOF while reading HTTP headers"
        );
        headers.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("Content-Length")
        {
            assert!(content_length.is_none(), "duplicate Content-Length header");
            content_length = Some(value.trim().parse::<usize>().expect("valid Content-Length"));
        }
    }
    let mut body = vec![0; content_length.unwrap_or(0)];
    if !body.is_empty() {
        request
            .read_exact(&mut body)
            .expect("read complete HTTP body");
    }
    HttpRequest {
        headers,
        body,
        content_length,
    }
}

/// Reads a chat-completions rerank request and returns deterministic `1.0` / `0.0` scores
/// for `m_0` and `m_1` matched strictly against `keep_marker` and `drop_marker`.
#[allow(dead_code)]
pub fn read_min_score_fixture_answers(
    request: &mut impl BufRead,
    keep_marker: &str,
    drop_marker: &str,
) -> Value {
    let req = read_http_request(request);
    assert!(req.content_length.is_some(), "Content-Length header");
    let payload: Value = serde_json::from_slice(&req.body).expect("valid chat request JSON");
    let prompt = payload["messages"]
        .as_array()
        .expect("chat messages")
        .iter()
        .find(|message| message["role"] == "user")
        .and_then(|message| message["content"].as_str())
        .expect("user message in chat request");

    let score_for = |id: &str| {
        let prefix = format!("[{id}] ");
        let mut candidates = prompt.lines().filter_map(|line| line.strip_prefix(&prefix));
        let candidate = candidates.next().expect("expected candidate in request");
        assert!(candidates.next().is_none(), "duplicate candidate {id}");
        let snippet = candidate.split_once(" | ").expect("candidate snippet").1;
        match (
            snippet.starts_with(keep_marker),
            snippet.starts_with(drop_marker),
        ) {
            (true, false) => 1.0,
            (false, true) => 0.0,
            _ => panic!("missing keep/drop marker for candidate {id}"),
        }
    };
    let (s0, s1) = (score_for("m_0"), score_for("m_1"));
    assert_ne!(s0, s1, "expected one keep and one drop candidate");
    json!({ "answers": [{"id": "m_0", "score": s0}, {"id": "m_1", "score": s1}] })
}

/// Reader wrapper that yields at most 7 bytes per `read()` call to simulate TCP fragmentation.
#[allow(dead_code)]
pub struct ShortReads<'a>(pub &'a [u8]);

impl Read for ShortReads<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(7);
        self.0.read(&mut buf[..len])
    }
}
