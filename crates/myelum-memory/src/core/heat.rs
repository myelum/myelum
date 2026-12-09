//! Deterministic integer heat decay for snapshot memories.
//!
//! Pure functions over snapshot memory state and an explicit UTC timestamp (`as_of`).
//! Uses a shipped 256-entry integer table (1/256 half-life steps); no runtime `pow()`.

use crate::contract::{MemoryKind, OutcomeCounts};
pub use crate::core::boot::{
    BOOT_MAX_READY_STORIES, BootCandidate, BootHandoffCandidate, BootPackInput, BootScope,
    pack_boot_envelope,
};

/// Minimum heat score required for an ordinary unpinned active entry to enter `boot`.
pub const BOOT_MIN_HEAT: u16 = 32;

/// Fixed pinned score.
pub const PIN_HEAT: u16 = 1_000;

/// Exact shipped table `T[r] = round(1_000_000 * 2^(-r/256))` for `0 <= r < 256`.
const DECAY_TABLE: [u64; 256] = [
    1_000_000_u64,
    997_296_u64,
    994_599_u64,
    991_910_u64,
    989_228_u64,
    986_553_u64,
    983_886_u64,
    981_225_u64,
    978_572_u64,
    975_926_u64,
    973_287_u64,
    970_655_u64,
    968_031_u64,
    965_413_u64,
    962_803_u64,
    960_200_u64,
    957_603_u64,
    955_014_u64,
    952_432_u64,
    949_856_u64,
    947_288_u64,
    944_727_u64,
    942_172_u64,
    939_625_u64,
    937_084_u64,
    934_550_u64,
    932_023_u64,
    929_503_u64,
    926_990_u64,
    924_483_u64,
    921_983_u64,
    919_490_u64,
    917_004_u64,
    914_525_u64,
    912_052_u64,
    909_586_u64,
    907_126_u64,
    904_673_u64,
    902_227_u64,
    899_788_u64,
    897_355_u64,
    894_928_u64,
    892_508_u64,
    890_095_u64,
    887_688_u64,
    885_288_u64,
    882_894_u64,
    880_507_u64,
    878_126_u64,
    875_752_u64,
    873_384_u64,
    871_022_u64,
    868_667_u64,
    866_318_u64,
    863_976_u64,
    861_639_u64,
    859_310_u64,
    856_986_u64,
    854_669_u64,
    852_358_u64,
    850_053_u64,
    847_755_u64,
    845_462_u64,
    843_176_u64,
    840_896_u64,
    838_623_u64,
    836_355_u64,
    834_094_u64,
    831_838_u64,
    829_589_u64,
    827_346_u64,
    825_109_u64,
    822_878_u64,
    820_653_u64,
    818_434_u64,
    816_221_u64,
    814_014_u64,
    811_813_u64,
    809_618_u64,
    807_428_u64,
    805_245_u64,
    803_068_u64,
    800_896_u64,
    798_731_u64,
    796_571_u64,
    794_417_u64,
    792_269_u64,
    790_127_u64,
    787_990_u64,
    785_860_u64,
    783_735_u64,
    781_616_u64,
    779_502_u64,
    777_394_u64,
    775_292_u64,
    773_196_u64,
    771_105_u64,
    769_020_u64,
    766_941_u64,
    764_867_u64,
    762_799_u64,
    760_737_u64,
    758_680_u64,
    756_628_u64,
    754_582_u64,
    752_542_u64,
    750_507_u64,
    748_478_u64,
    746_454_u64,
    744_435_u64,
    742_423_u64,
    740_415_u64,
    738_413_u64,
    736_416_u64,
    734_425_u64,
    732_439_u64,
    730_459_u64,
    728_484_u64,
    726_514_u64,
    724_550_u64,
    722_590_u64,
    720_637_u64,
    718_688_u64,
    716_745_u64,
    714_807_u64,
    712_874_u64,
    710_946_u64,
    709_024_u64,
    707_107_u64,
    705_195_u64,
    703_288_u64,
    701_386_u64,
    699_490_u64,
    697_598_u64,
    695_712_u64,
    693_831_u64,
    691_955_u64,
    690_084_u64,
    688_218_u64,
    686_357_u64,
    684_501_u64,
    682_650_u64,
    680_805_u64,
    678_964_u64,
    677_128_u64,
    675_297_u64,
    673_471_u64,
    671_650_u64,
    669_834_u64,
    668_023_u64,
    666_216_u64,
    664_415_u64,
    662_618_u64,
    660_827_u64,
    659_040_u64,
    657_258_u64,
    655_481_u64,
    653_708_u64,
    651_941_u64,
    650_178_u64,
    648_420_u64,
    646_666_u64,
    644_918_u64,
    643_174_u64,
    641_435_u64,
    639_701_u64,
    637_971_u64,
    636_246_u64,
    634_525_u64,
    632_810_u64,
    631_099_u64,
    629_392_u64,
    627_690_u64,
    625_993_u64,
    624_300_u64,
    622_612_u64,
    620_929_u64,
    619_250_u64,
    617_576_u64,
    615_906_u64,
    614_240_u64,
    612_579_u64,
    610_923_u64,
    609_271_u64,
    607_624_u64,
    605_981_u64,
    604_342_u64,
    602_708_u64,
    601_078_u64,
    599_453_u64,
    597_832_u64,
    596_216_u64,
    594_604_u64,
    592_996_u64,
    591_392_u64,
    589_793_u64,
    588_198_u64,
    586_608_u64,
    585_022_u64,
    583_440_u64,
    581_862_u64,
    580_289_u64,
    578_720_u64,
    577_155_u64,
    575_595_u64,
    574_038_u64,
    572_486_u64,
    570_938_u64,
    569_394_u64,
    567_855_u64,
    566_319_u64,
    564_788_u64,
    563_261_u64,
    561_738_u64,
    560_219_u64,
    558_704_u64,
    557_193_u64,
    555_687_u64,
    554_184_u64,
    552_686_u64,
    551_191_u64,
    549_701_u64,
    548_215_u64,
    546_732_u64,
    545_254_u64,
    543_780_u64,
    542_309_u64,
    540_843_u64,
    539_380_u64,
    537_922_u64,
    536_467_u64,
    535_017_u64,
    533_570_u64,
    532_127_u64,
    530_689_u64,
    529_254_u64,
    527_823_u64,
    526_395_u64,
    524_972_u64,
    523_553_u64,
    522_137_u64,
    520_725_u64,
    519_317_u64,
    517_913_u64,
    516_512_u64,
    515_116_u64,
    513_723_u64,
    512_334_u64,
    510_949_u64,
    509_567_u64,
    508_189_u64,
    506_815_u64,
    505_445_u64,
    504_078_u64,
    502_715_u64,
    501_356_u64,
];

/// Returns `(half_life_minutes, initial_heat_milli)` for a memory kind (`ARCHITECTURE.md:137`).
#[must_use]
pub const fn kind_decay_params(kind: MemoryKind) -> (u64, u16) {
    match kind {
        MemoryKind::Invariant => (90 * 1_440, 1_000),
        MemoryKind::Decision => (30 * 1_440, 950),
        MemoryKind::Blocker => (7 * 1_440, 1_000),
        MemoryKind::Finding => (14 * 1_440, 800),
        MemoryKind::File => (2 * 1_440, 750),
        MemoryKind::DeadEnd => (14 * 1_440, 800),
    }
}

/// Floors UTC seconds to the start of the UTC minute.
#[must_use]
pub const fn floor_to_minute_secs(utc_secs: i64) -> i64 {
    utc_secs.div_euclid(60).saturating_mul(60)
}

/// Computes deterministic integer heat (`0..=1000`) for one active memory entry at `as_of_secs`.
#[must_use]
pub fn compute_heat(kind: MemoryKind, pinned: bool, last_touch_secs: i64, as_of_secs: i64) -> u16 {
    if pinned {
        return PIN_HEAT;
    }
    let touch_min = last_touch_secs.div_euclid(60);
    let as_of_min = as_of_secs.div_euclid(60);
    let age_minutes = (as_of_min - touch_min).max(0);
    let age_u128 = u128::try_from(age_minutes).unwrap_or(0);
    let (h_minutes, weight) = kind_decay_params(kind);
    let k = age_u128.saturating_mul(256) / u128::from(h_minutes);
    if k >= 16 * 256 {
        return 0;
    }
    let shift = (k / 256) as u32;
    let rem = (k % 256) as usize;
    let numerator = u128::from(weight) * u128::from(DECAY_TABLE[rem]);
    let denominator = 1_000_000_u128 << shift;
    (numerator / denominator) as u16
}

/// Computes heat with explicit outcome scaling (B1): `base × (2+used) / (2+used+ignored)`,
/// integer floor. Pins and invariants are never scaled; zero outcomes keep the 1.5 value.
#[must_use]
pub fn compute_heat_with_outcomes(
    kind: MemoryKind,
    pinned: bool,
    last_touch_secs: i64,
    as_of_secs: i64,
    outcomes: OutcomeCounts,
) -> u16 {
    let base = compute_heat(kind, pinned, last_touch_secs, as_of_secs);
    if pinned || kind == MemoryKind::Invariant {
        return base;
    }
    let used = u64::from(outcomes.used);
    let ignored = u64::from(outcomes.ignored);
    let scaled = u64::from(base) * (2 + used) / (2 + used + ignored);
    // The factor is at most 1, so `scaled <= base <= 1000` and the cast cannot truncate.
    scaled as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decay_matches_spec_half_lives_and_bounds() {
        let t0 = 1_795_700_000;
        // Open blocker starts at 1000 and scores 500 after 7 days.
        assert_eq!(compute_heat(MemoryKind::Blocker, false, t0, t0), 1000);
        assert_eq!(
            compute_heat(MemoryKind::Blocker, false, t0, t0 + 7 * 86_400),
            500
        );
        // Decision starts at 950, 475 after 30 days.
        assert_eq!(compute_heat(MemoryKind::Decision, false, t0, t0), 950);
        assert_eq!(
            compute_heat(MemoryKind::Decision, false, t0, t0 + 30 * 86_400),
            475
        );
        // Clock reversal clamps negative age to 0.
        assert_eq!(compute_heat(MemoryKind::Finding, false, t0 + 3600, t0), 800);
        // DeadEnd matches Finding decay (14-day half-life, 800 initial).
        assert_eq!(compute_heat(MemoryKind::DeadEnd, false, t0, t0), 800);
        assert_eq!(
            compute_heat(MemoryKind::DeadEnd, false, t0, t0 + 14 * 86_400),
            400
        );
        // Beyond 16 half-lives returns 0.
        assert_eq!(
            compute_heat(MemoryKind::File, false, t0, t0 + 33 * 86_400),
            0
        );
        // Pins never cool.
        assert_eq!(
            compute_heat(MemoryKind::Invariant, true, t0, t0 + 10_000 * 86_400),
            1000
        );
    }

    #[test]
    fn v16_zero_outcomes_equal_legacy_heat_for_every_kind() {
        let t0 = 1_795_700_000;
        let kinds = [
            MemoryKind::Invariant,
            MemoryKind::Decision,
            MemoryKind::Blocker,
            MemoryKind::Finding,
            MemoryKind::File,
            MemoryKind::DeadEnd,
        ];
        let cases = kinds.into_iter().flat_map(|kind| {
            [false, true].into_iter().flat_map(move |pinned| {
                [0, 3_600, 86_400, 7 * 86_400, 30 * 86_400].map(move |age| (kind, pinned, age))
            })
        });
        for (kind, pinned, age) in cases {
            assert_eq!(
                compute_heat_with_outcomes(kind, pinned, t0, t0 + age, OutcomeCounts::default()),
                compute_heat(kind, pinned, t0, t0 + age),
                "{kind:?} pinned={pinned} age={age}"
            );
        }
    }

    #[test]
    fn v16_outcome_scaling_floors_and_skips_pins_and_invariants() {
        let t0 = 1_795_700_000;
        let counts = |used: u32, ignored: u32| OutcomeCounts {
            used,
            ignored,
            contradicted: 0,
        };
        // Fresh decision base is 950: 950×2/4=475, 950×3/5=570.
        assert_eq!(
            compute_heat_with_outcomes(MemoryKind::Decision, false, t0, t0, counts(0, 2)),
            475
        );
        assert_eq!(
            compute_heat_with_outcomes(MemoryKind::Decision, false, t0, t0, counts(1, 2)),
            570
        );
        // floor(950×2/3) = 633, not 634; scaling applies to the decayed base too.
        assert_eq!(
            compute_heat_with_outcomes(MemoryKind::Decision, false, t0, t0, counts(0, 1)),
            633
        );
        assert_eq!(
            compute_heat_with_outcomes(
                MemoryKind::Decision,
                false,
                t0,
                t0 + 30 * 86_400,
                counts(0, 1)
            ),
            316
        );
        // Contradicted alone never scales.
        assert_eq!(
            compute_heat_with_outcomes(
                MemoryKind::Decision,
                false,
                t0,
                t0,
                OutcomeCounts {
                    contradicted: 5,
                    ..OutcomeCounts::default()
                }
            ),
            950
        );
        // Pins keep PIN_HEAT; invariants keep their unscaled decay value.
        assert_eq!(
            compute_heat_with_outcomes(MemoryKind::Decision, true, t0, t0, counts(0, 9)),
            PIN_HEAT
        );
        assert_eq!(
            compute_heat_with_outcomes(MemoryKind::Invariant, false, t0, t0, counts(0, 9)),
            1000
        );
        assert_eq!(
            compute_heat_with_outcomes(
                MemoryKind::Invariant,
                false,
                t0,
                t0 + 90 * 86_400,
                counts(0, 9)
            ),
            compute_heat(MemoryKind::Invariant, false, t0, t0 + 90 * 86_400)
        );
        // A zero base stays zero even with used outcomes.
        assert_eq!(
            compute_heat_with_outcomes(MemoryKind::File, false, t0, t0 + 33 * 86_400, counts(9, 0)),
            0
        );
    }

    #[test]
    fn decay_table_matches_exact_rounded_formula() {
        for (r, &val) in DECAY_TABLE.iter().enumerate() {
            let expected = (1_000_000.0_f64 * 2.0_f64.powf(-(r as f64) / 256.0)).round() as u64;
            assert_eq!(val, expected, "mismatch at table index {r}");
        }
    }

    #[test]
    fn inv_mem_13_floor_to_minute_secs_handles_i64_min_without_overflow() {
        assert_eq!(floor_to_minute_secs(i64::MIN), i64::MIN);
        assert_eq!(floor_to_minute_secs(i64::MIN + 7), i64::MIN);
        assert_eq!(floor_to_minute_secs(i64::MIN + 8), i64::MIN + 8);
        assert_eq!(floor_to_minute_secs(-1), -60);
        assert_eq!(floor_to_minute_secs(59), 0);
        assert_eq!(floor_to_minute_secs(60), 60);
    }
}
