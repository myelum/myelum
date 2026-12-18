//! Numeric-only offline metering. Usage and hypothetical packet savings are separate.
use clap::Parser;
use serde::Deserialize;
use serde_json::{Number, Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const LIMIT: u64 = 1 << 20;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Parser)]
#[command(
    name = "myelum meter",
    about = "Measure local usage or A/B differences. No network or text transcripts."
)]
struct Args {
    /// Read one JSON record (input includes cache, output includes reasoning).
    #[arg(long, required = true)]
    stdin: bool,
    /// Compare {a: usage, b: usage}, reporting A minus B.
    #[arg(long)]
    compare: bool,
    /// USD per million tokens by exact model ID. Default ~/.config/myelum/pricing.json.
    #[arg(long)]
    prices: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    baseline: u64,
    payload: u64,
    reread: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Usage {
    model: String,
    input_tokens: u64,
    cached_input_tokens: u64,
    #[serde(default)]
    cache_write_input_tokens: u64,
    output_tokens: u64,
    reasoning_output_tokens: Option<u64>,
    max_request_input_tokens: Option<u64>,
    #[serde(default)]
    comparisons: Vec<Packet>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    a: Usage,
    b: Usage,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prices {
    models: BTreeMap<String, Rates>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rates {
    input: Number,
    cached: Number,
    output: Number,
    // Use only for a known, uniform retention tier. Unknown writes stay unpriced.
    write: Option<Number>,
    max_request_input_tokens: Option<u64>,
    source: String,
    as_of: String,
}

// Up to six decimals in the rate per million. All math is in trillionths of a dollar.
fn rate(n: &Number) -> Result<i128> {
    let literal = n.to_string();
    let (whole, fraction) = literal.split_once('.').unwrap_or((&literal, ""));
    if whole.starts_with('-') || fraction.len() > 6 {
        return Err("unsupported rate precision or sign");
    }
    let scaled = format!("{whole}{fraction:0<6}");
    let value = scaled.parse::<u64>().map_err(|_| "invalid rate")?;
    if value > 1_000_000_000_000 {
        return Err("rate out of bounds");
    }
    Ok(value.into())
}

fn dollars(value: Option<i128>) -> Result<Option<Number>> {
    value
        .map(|v| {
            let abs = v.abs();
            let unit = 1_000_000_000_000i128;
            format!(
                "{}{}.{:012}",
                if v < 0 { "-" } else { "" },
                abs / unit,
                abs % unit
            )
            .parse()
            .map_err(|_| "invalid amount")
        })
        .transpose()
}

impl Usage {
    fn total(&self) -> i128 {
        i128::from(self.input_tokens) + i128::from(self.output_tokens)
    }

    fn fresh(&self) -> Result<u64> {
        if self.model.trim().is_empty()
            || self.model.len() > 160
            || self.model.contains(char::is_control)
        {
            return Err("invalid model id");
        }
        if self
            .max_request_input_tokens
            .is_some_and(|x| x > self.input_tokens || (x == 0 && self.input_tokens != 0))
        {
            return Err("inconsistent per-request input");
        }
        self.input_tokens
            .checked_sub(self.cached_input_tokens)
            .and_then(|n| n.checked_sub(self.cache_write_input_tokens))
            .ok_or("cache exceeds input")
    }

    fn packet_delta(&self) -> Result<Option<i64>> {
        if self.comparisons.is_empty() {
            return Ok(None);
        }
        let delta: i128 = self
            .comparisons
            .iter()
            .map(|p| i128::from(p.baseline) - i128::from(p.payload) - i128::from(p.reread))
            .sum();
        i64::try_from(delta)
            .map(Some)
            .map_err(|_| "packet delta out of range")
    }

    fn bill(&self, fresh: u64, rates: &Rates) -> Result<Option<i128>> {
        let peak = self.max_request_input_tokens.unwrap_or(self.input_tokens);
        if rates
            .max_request_input_tokens
            .is_some_and(|limit| peak > limit)
        {
            return Ok(None);
        }
        let write = match &rates.write {
            Some(n) => rate(n)?,
            None if self.cache_write_input_tokens != 0 => return Ok(None),
            None => 0,
        };
        Ok(Some(
            i128::from(fresh) * rate(&rates.input)?
                + i128::from(self.cached_input_tokens) * rate(&rates.cached)?
                + i128::from(self.cache_write_input_tokens) * write
                + i128::from(self.output_tokens) * rate(&rates.output)?,
        ))
    }

    fn measure(&self, prices: &Prices) -> Result<(Value, Option<i128>)> {
        let fresh = self.fresh()?;
        let non_reasoning = self
            .reasoning_output_tokens
            .map(|n| {
                self.output_tokens
                    .checked_sub(n)
                    .ok_or("reasoning exceeds output")
            })
            .transpose()?;
        let rates = prices.models.get(&self.model);
        let bill = match rates {
            Some(r) if !r.source.trim().is_empty() && !r.as_of.trim().is_empty() => {
                self.bill(fresh, r)?
            }
            _ => None,
        };
        let total = u64::try_from(self.total()).map_err(|_| "usage out of range")?;
        let value = json!({
            "model": self.model,
            "input_tokens": self.input_tokens,
            "uncached_input_tokens": fresh,
            "cached_input_tokens": self.cached_input_tokens,
            "cache_write_input_tokens": self.cache_write_input_tokens,
            "output_tokens": self.output_tokens,
            "reasoning_output_tokens": self.reasoning_output_tokens,
            "non_reasoning_output_tokens": non_reasoning,
            "total_tokens": total,
            "delta_tokens": self.packet_delta()?,
            "cost_usd": dollars(bill)?,
            "pricing": if bill.is_some() { "configured" } else { "unavailable" },
        });
        Ok((value, bill))
    }
}

fn read<T: serde::de::DeserializeOwned>(reader: impl Read) -> Result<T> {
    let mut buffer = Vec::new();
    reader
        .take(LIMIT + 1)
        .read_to_end(&mut buffer)
        .map_err(|_| "cannot read input")?;
    if buffer.len() as u64 > LIMIT {
        return Err("input exceeds 1 MiB");
    }
    serde_json::from_slice(&buffer).map_err(|_| "invalid meter JSON")
}

fn load(path: Option<PathBuf>) -> Result<Prices> {
    let explicit = path.is_some();
    let Some(path) = path.or_else(|| {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/myelum/pricing.json"))
    }) else {
        return Ok(Prices::default());
    };
    match std::fs::File::open(path) {
        Ok(f) => read(f),
        Err(e) if !explicit && e.kind() == io::ErrorKind::NotFound => Ok(Prices::default()),
        Err(_) => Err("cannot read price catalog"),
    }
}

fn evaluate(reader: impl Read, compare: bool, prices: &Prices) -> Result<Value> {
    if !compare {
        return Ok(read::<Usage>(reader)?.measure(prices)?.0);
    }
    let pair: Pair = read(reader)?;
    let (a, cost_a) = pair.a.measure(prices)?;
    let (b, cost_b) = pair.b.measure(prices)?;
    let delta =
        i64::try_from(pair.a.total() - pair.b.total()).map_err(|_| "difference out of range")?;
    // Keep an otherwise representable total comparison available even when
    // offsetting input and output differences exceed the signed range.
    let difference = |x: u64, y: u64| i64::try_from(i128::from(x) - i128::from(y)).ok();
    Ok(json!({
        "a": a, "b": b, "delta_tokens": delta,
        "delta_output_tokens": difference(pair.a.output_tokens, pair.b.output_tokens),
        "delta_reasoning_output_tokens": pair.a.reasoning_output_tokens
            .zip(pair.b.reasoning_output_tokens).and_then(|(x, y)| difference(x, y)),
        "delta_usd": dollars(cost_a.zip(cost_b).map(|(x, y)| x - y))?,
    }))
}

/// In-process numeric-only usage metering against `~/.config/myelum/pricing.json`.
pub(crate) fn measure_usage_json(payload: &Value) -> Option<Value> {
    let prices = load(None).ok()?;
    let usage: Usage = serde_json::from_value(payload.clone()).ok()?;
    usage.measure(&prices).ok().map(|(val, _)| val)
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let argv = std::iter::once(OsString::from("meter")).chain(args.iter().cloned());
    let opts = match Args::try_parse_from(argv) {
        Ok(o) => o,
        Err(e) => {
            if !e.use_stderr() {
                let _ = e.print();
                return ExitCode::SUCCESS;
            }
            let _ = writeln!(
                io::stderr(),
                "usage: myelum meter --stdin [--compare] [--prices PATH]"
            );
            return ExitCode::from(2);
        }
    };
    match load(opts.prices).and_then(|prices| evaluate(io::stdin().lock(), opts.compare, &prices)) {
        Ok(result) if writeln!(io::stdout().lock(), "{result}").is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "meter: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Value {
        json!({"model":"gpt-6.3-astra","input_tokens":100, "cached_input_tokens":50,"output_tokens":10})
    }
    fn check(v: &Value, pair: bool) -> Result<Value> {
        let p = read(&include_bytes!("../../../adapters/meter/pricing.json")[..])?;
        evaluate(v.to_string().as_bytes(), pair, &p)
    }
    #[test]
    fn short_rates_and_signed_packets() -> Result<()> {
        let mut v = sample();
        v["comparisons"] = json!([{"baseline": 20,"payload":16,"reread":13},{"baseline":10,"payload":7,"reread":0}]);
        let m = check(&v, false)?;
        assert_eq!(m["uncached_input_tokens"], 50);
        assert_eq!(m["cost_usd"], 0.00082);
        assert_eq!(m["delta_tokens"], -6);
        Ok(())
    }
    #[test]
    fn reasoning_is_an_optional_subset_of_output() -> Result<()> {
        let mut a = sample();
        a["reasoning_output_tokens"] = json!(0);
        let mut b = sample();
        b["reasoning_output_tokens"] = json!(8);
        let m = check(&json!({"a":a,"b":b}), true)?;
        assert_eq!(m["a"]["reasoning_output_tokens"], 0);
        assert_eq!(m["b"]["non_reasoning_output_tokens"], 2);
        assert_eq!(m["b"]["total_tokens"], 110);
        assert_eq!(m["delta_tokens"], 0);
        assert_eq!(m["delta_usd"], 0.0);
        assert_eq!(m["delta_reasoning_output_tokens"], -8);
        b["output_tokens"] = json!(12);
        let m = check(&json!({"a":sample(),"b":b}), true)?;
        assert_eq!(m["delta_output_tokens"], -2);
        assert!(m["delta_reasoning_output_tokens"].is_null());
        assert!(m["a"]["reasoning_output_tokens"].is_null());
        assert!(m["a"]["non_reasoning_output_tokens"].is_null());
        for n in [json!(-1), json!(11), json!(3.2), json!(true)] {
            a["reasoning_output_tokens"] = n;
            assert!(check(&a, false).is_err());
        }
        Ok(())
    }
    #[test]
    fn fewer_tokens_can_cost_more() -> Result<()> {
        let a = sample();
        let mut b = a.clone();
        b["input_tokens"] = json!(99);
        b["cached_input_tokens"] = json!(0);
        let m = check(&json!({"a":a,"b":b}), true)?;
        assert_eq!(m["delta_tokens"], 1);
        assert_eq!(m["delta_usd"], -0.000372);
        Ok(())
    }
    #[test]
    fn unknown_and_unpriced_not_zero() -> Result<()> {
        let mut v = sample();
        v["model"] = json!("gpt-6.3-astra-other");
        let m = check(&json!({"a":v,"b":sample()}), true)?;
        assert!(m["a"]["cost_usd"].is_null());
        assert!(m["a"]["delta_tokens"].is_null());
        assert!(m["delta_usd"].is_null());
        let mut v = sample();
        v["cache_write_input_tokens"] = json!(2);
        let p = check(&v, false)?;
        assert!(p["cost_usd"].is_null());
        assert_eq!(p["uncached_input_tokens"], 48);
        Ok(())
    }
    #[test]
    fn short_context_limit_applies_to_requests() -> Result<()> {
        let mut v = sample();
        v["input_tokens"] = json!(272_001);
        assert!(check(&v, false)?["cost_usd"].is_null());
        v["max_request_input_tokens"] = json!(272_000);
        assert_eq!(check(&v, false)?["pricing"], "configured");
        Ok(())
    }
    #[test]
    fn reject_invalid_or_oversize_usage() {
        let mut v = sample();
        for n in [json!(-1), json!(101), json!(3.2), json!(true)] {
            v["cached_input_tokens"] = n;
            assert!(check(&v, false).is_err());
        }
        let mut v = sample();
        v["cache_write_input_tokens"] = json!(51);
        assert!(check(&v, false).is_err());
        v = sample();
        v["output_tokens"] = json!(u64::MAX);
        assert!(check(&v, false).is_err());
        assert!(read::<Usage>(io::repeat(0)).is_err());
    }
    #[test]
    fn numeric_only_no_unexpected_fields() {
        let mut v = sample();
        v["transcript"] = json!("untrusted");
        assert!(check(&v, false).is_err());
    }
}
