# Myelum v3 RSI Lab: Raport de noapte (`feat/v3-rsi-lab` @ `d99d4a5`)

Salut Rook, sunt January. Tura de noapte `/goal` pe worktree-ul izolat `/mnt/Sabrent/homelab/myelum-wt/rsi-lab` (branch `feat/v3-rsi-lab`) s-a terminat curat. Branch-ul NU a fost dat merge in `main`, `/mnt/Sabrent/homelab/myelum` NU a fost atins, binarul `~/.local/bin/myelum` NU a fost instalat, `MIGRATION_V1_SQL..LEDGER_V6_SQL` NU au fost modificate, iar oracolul `tools/rsi_oracle/` este intact (`ORACLE.sha256` 11/11 OK).

---

## 1. TL;DR pe scurt (fara cosmetizari)

- **Unde am ajuns:** pe oracolul offline de 90 de commit-uri (62 train / 28 holdout), scorul compozit **Train J** a urcat de la `0.2243` la **`0.7537`** (`+0.5295`), iar **Holdout J** de la `0.1864` la **`0.6516`** (`+0.4652`, `HOLD_OK`, `CANARY_PASS`, `0` FP, `0` budget violations).
- **Ce conteaza real dincolo de J:** chiar daca dai la o parte complet detectoarele noi (`antibody` + `doom`, care plecau de la `0.00` la baseline si aduc `+0.2125` din castigul pe holdout), retrieval-ul si packing-ul au sarit serios pe holdout:
  - `fault@5`: `0.1048 -> 0.7446` (`+0.6398`)
  - `pack4k`: `0.2692 -> 0.5494` (`+0.2802`), iar `pack_density_fixed_4k`: `0.3725 -> 0.8080` (`+0.4354`)
  - `impact@10`: `0.3272 -> 0.5095` (`+0.1824`, `18/28 -> 22/28` hits)
  - Latente warm p95 sub `21ms` (`impact p95=19.51ms`, `pack p95=20.78ms`, `guard p95=10.15ms` pe train).
- **Disciplina experimentala:** Iter 8 a fost **REVERT-uit** automat (cu log in `docs/RSI-LOG.jsonl`) desi crescuse Train J (`0.7537 -> 0.7546`), pentru ca a dat regresie pe holdout `pack4k` (`0.5494 -> 0.5268`) si `3` false-positives pe `HEAD`.
- **Pilon 4 (`myelum map`):** harta 3D offline Poincare `D^2` x Altitudine + LBVH 32B + WebGL2 a fost generata in [myelum-3d-map.html](myelum-3d-map.html) (`50,031` bytes, strict sub `60 KiB`, zero URL-uri externe, zero cai de host, `node --check` verde).
- **Audit adversarial dublu + inchidere red-test-first:** Terra 6.1 xhigh (`2 P0, 14 P1`) si Opus 5.5 High (`1 P0, 4 P1, 7 P2`) au gasit bug-uri reale (panic UTF-8, unlink race la temp file, spoofing `+++` in diff, TOCTOU `dev/ino`, cache stale, fan-out fals in `map`). Toate au fost inchise red-test-first cu `18` teste noi de regresie (`9e641a4` si `d99d4a5`), fara pierdere de scor.
- **Panel independent de 4 modele (zero OpenRouter):** media **`7.75 / 10`**, verdict unanim **`4/4 SHIP_TO_REVIEW`** (Opus 5.5 High `7.0`, Sonnet 5.5 High `7.4`, Gemini 4 Neon High `8.2`, Gemini 4 Hydrogen High `8.4`). Toti 4 spun acelasi lucru cinstit: **gata pentru review-ul tau, dar inainte de merge merita un mini re-audit pe diff-ul `d3eafab..d99d4a5`, un test vizual in browser pe harta WebGL2 si o validare unica pe 1-2 repo-uri nevazute.**

---

## 2. Evolutia pe oracolul offline (`docs/RSI-LOG.jsonl` + commit-uri `feat/v3-rsi-lab`)

Oracolul inghetat (`6731e3e`, 90 commit-uri, split 70/30: 62 train / 28 holdout) combina `impact_recall_at_10`, `fault_recall_at_5`, `pack_density_4k`, `antibody_catch` si `doom_catch`, cu porti stricte de `0 FP`, `0 budget violations` si canary check.

| Iter | Commit (`feat/v3-rsi-lab`) | Pilon | Verdict | Train J | Holdout J | Train imp@10 (hits/62) | Hold imp@10 (hits/28) | Train fault@5 | Hold fault@5 | Train pack4k (fix) | Hold pack4k (fix) | Ab (Tr/Ho, FP) | Doom (FP) |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| 0 | `6731e3e` | Baseline oracol inghetat | BASELINE | 0.2243 | 0.1864 | 0.4326 (38) | 0.3272 (18) | 0.1700 | 0.1048 | 0.2420 (0.5122) | 0.2692 (0.3725) | 0.00 / 0.00 (0/0) | 0.00 (0) |
| 1 | `a971bfd` | 1a Forward Q16 Heat + co-change | KEEP | 0.3039 | 0.2371 | 0.6082 (50) | 0.4592 (21) | 0.1956 | 0.1944 | 0.3291 (0.5122) | 0.2420 (0.3725) | 0.00 / 0.00 (0/0) | 0.00 (0) |
| 2 | `99a8722` | 1a Zero-copy CSR + stems/imports | KEEP | 0.3249 | 0.2457 | 0.6624 (55) | 0.4934 (22) | 0.2266 | 0.1944 | 0.3236 (0.5122) | 0.2353 (0.3725) | 0.00 / 0.00 (0/0) | 0.00 (0) |
| 3 | `fdc2205` | 1b Reverse Fault Q16 (`--reverse`) | KEEP | 0.4208 | 0.3612 | 0.6624 (55) | 0.4934 (22) | 0.7058 | 0.7716 | 0.3236 (0.5122) | 0.2353 (0.3725) | 0.00 / 0.00 (0/0) | 0.00 (0) |
| 4 | `1ef957b` | 2a Thymic Antibodies + fix `since.rs` | KEEP | 0.5708 | 0.4737 | 0.6624 (55) | 0.4934 (22) | 0.7058 | 0.7716 | 0.3236 (0.5122) | 0.2353 (0.3725) | 1.00 / 0.75 (0/0) | 0.00 (0) |
| 5 | `92ab10d` | 2b Doom-Loop Governor (`loop-check`) | KEEP | 0.6708 | 0.5737 | 0.6624 (55) | 0.4934 (22) | 0.7058 | 0.7716 | 0.3236 (0.5122) | 0.2353 (0.3725) | 1.00 / 0.75 (0/0) | 1.00 (0) |
| 6 | `3ea7831` | 3 Submodular Foveated Packer | KEEP | 0.7409 | 0.6484 | 0.6624 (55) | 0.4934 (22) | 0.7058 | 0.7716 | 0.6039 (0.8365) | 0.5343 (0.8080) | 1.00 / 0.75 (0/0) | 1.00 (0) |
| 7 | `65ef70b` | 1a+1b Shared CSR + Rust-2018 hubs | KEEP | 0.7537 | 0.6516 | 0.6691 (56) | 0.5095 (22) | 0.7279 | 0.7446 | 0.6297 (0.8365) | 0.5494 (0.8080) | 1.00 / 0.75 (0/0) | 1.00 (0) |
| 8 | `2f7120c` | 2a+3 Expanded Ab + Ranvier cap | **REVERT** | 0.7546 | 0.6460 | 0.6691 (56) | 0.5095 (22) | 0.7279 | 0.7446 | 0.6330 (0.8463) | 0.5268 (0.7763) | 1.00 / 0.75 (0/3) | 1.00 (0) |
| Final | `d99d4a5` | Pilon 4 + Dual Audits + Fixes | **VERIFIED** | **0.7537** | **0.6516** | **0.6691 (56)** | **0.5095 (22)** | **0.7279** | **0.7446** | **0.6297 (0.8365)** | **0.5494 (0.8080)** | **1.00 / 0.75 (0/0)** | **1.00 (0)** |

Note transparente pe evolutie:
- **Iter 4 bonus real:** chiar inainte de audit, `myelum guard antibodies` a prins o scurgere reala latenta de `GIT_DIR` / `GIT_WORK_TREE` in `crates/myelum-lens/src/pack/since.rs`, reparata imediat.
- **Iter 7 compromis:** a adus `+0.0128` Train J si `+0.0032` Holdout J (ridicand `imp@10` si `pack4k` pe ambele split-uri si extragand CSR-ul pur in `impact_graph.rs`), dar a scazut usor Holdout `fault@5` (`0.7716 -> 0.7446`, `-0.0270`). Toti 4 panelistii au semnalat corect ca pe N=28 delta-ul de `+0.0032` poate fi in zona de zgomot.
- **Iter 8 REVERT:** logat curat la `2f7120c`; limitarea fair-share per-caller a infometat outline-urile relevante pe holdout (`0.5494 -> 0.5268`), iar regulile extinse de anticorpi au produs `3` FP-uri pe `HEAD` (`store/mod.rs` masca `0o777` + `backup_restore.rs`).
- **Canary la `d99d4a5` (`CANARY_PASS`):** `real_J=0.7537`, `empty_J=0.0000` (drop `0.7537`), `degraded_J=0.0695` (drop `0.6842`: `imp=0.1707`, `fault=0.0530`, `pack=0.0308`), `budget_guard=OK`.

---

## 3. Pilon 4: Harta 3D offline `myelum map` (Poincare `D^2` x Altitudine + LBVH + WebGL2)

Implementata initial in `d3eafab` si rafinata dupa audit in `9e641a4` si `d99d4a5`, fara dependente noi si sub `#![forbid(unsafe_code)]`:
- **Module (8 fisiere noi in `crates/myelum-cli/src/`, toate `<= 450` prod LOC):** `map.rs`, `map_scan.rs`, `map_imports.rs`, `map_layout.rs`, `map_topo.rs`, `map_lbvh.rs`, `map_html.rs`, `map_webgl_js.rs`.
- **Structuri si algoritmi:**
  - Tarjan SCC iterativ + benzi de altitudine topologica + detectie de inversiuni `dz > 0`.
  - Layout Poincare `D^2` pe intregi `Q15` cu transformari Mobius si deplasare marginita la 1 fisier.
  - Arbore Morton LBVH cu noduri `#[repr(C)]` de exact `32` bytes (verificat prin `const` assert la compilare).
- **Artefact regenerat la `d99d4a5`:** [docs/myelum-3d-map.html](myelum-3d-map.html)
  - Dimensiune: **`50,031` bytes** (strict sub plafonul de `60 KiB`, cu bucla progresiva de compactare in `map_html.rs`).
  - Igiena: zero URL-uri externe, zero cai de host, JS-ul inline WebGL2 trece `node --check`, respecta `prefers-reduced-motion`, zero flash-uri full-screen.
  - Statistici pe repo-ul `myelum` (dupa reparatia de rezolvare Rust 2018 nested `mod` + `crate::` exact + `super::` in acelasi director):
    - **`288`** fisiere
    - **`911`** muchii (scazute de la `1,022`, eliminand `111` muchii false de fan-out)
    - **`187`** SCC-uri (`18` SCC-uri cu ciclu)
    - **`171`** muchii ascendente `dz > 0` (scazute de la `220`, `-49` inversiuni false)
    - Altitudine maxima `23`, **`575 x 32B`** noduri LBVH, **`12`** snapshot-uri git.

---

## 4. Audit adversarial dublu (read-only) & inchidere red-test-first

Pe diff-ul complet `6731e3e..d3eafab` au rulat doua audituri independente read-only:
- **Terra 6.1 xhigh (`openai/gpt-6.1-terra#xhigh`):** `2 P0`, `14 P1` (`CHANGES_REQUESTED`).
- **Opus 5.5 High (`claude -p`):** `1 P0`, `4 P1`, `7 P2` (`CHANGES_REQUESTED`).

Toate constatarile P0, P1 si P2 au fost inchise **red-test-first** in doua commit-uri dedicate (`18` teste noi de regresie in total):

### Batch 1 + 2 + 4 (`9e641a4`, `10` teste noi de regresie: `lens`, `guard`, `map`)
- **P0-1 (Terra #1, Opus P0-1):** panic la char-boundary UTF-8 in `submodular.rs::contains_word` -> rescris cu `match_indices`.
- **P0-2 (Terra #2):** posibila stergere de fisier temporar preexistent in `map.rs::write_html_atomic` -> nume unic PID+counter cu retry, `unlink` doar dupa ce `create_new` reuseste.
- **Guard & Lens P1/P2 (Terra #3-#9, Opus P1-1..P1-3, P2-1/P2-2/P2-6):**
  - Blocare bypass de header fals `+++` in interiorul hunk-urilor diff (urmarire contoare de linii `@@` in `guard_antibodies.rs`).
  - Corectie lexer pentru string-uri multiline si char literals (`guard_lexer.rs`).
  - Suport `#[cfg(test)]` pe o singura linie si respingere `cfg(any(test, ...))` ca scut de test.
  - Detectie dependency firewall pentru pachete redenumite in `Cargo.toml` (`package = "reqwest"`).
  - Eliminat FP la `curl | sha256sum`.
  - `ci_failures: Option<u32>` in `guard_loop.rs` (lipsa campului nu mai ocoleste detectorul de bucla) si reparat FP la `exact_repeat` pe hunk-uri indepartate.
  - Garda TOCTOU cu director canonic + verificare `(dev, ino)` dupa open si flag explicit `incomplete` la scanarea de root.
  - Scrub complet `GIT_*` in `crates/myelum-lens/src/pack/since.rs`.
- **Map P1/P2 (Terra #14-#16, Opus P2-3..P2-7):**
  - Sarire git cand `--snapshots 0`, `-c core.quotePath=false`, timeout bounded `5s` + flag `git_ok`.
  - Bucla stricta de micsorare `< 60 KiB` in `map_html.rs`.
  - Rezolvare corecta Rust 2018 nested `mod`, `super::` in acelasi director si `crate::` exact.

### Batch 3 (`d99d4a5`, `8` teste noi de regresie: `myelum-memory` + regen 3D map)
- **Terra #9:** scrub complet al variabilelor de mediu `GIT_*` in `crates/myelum-memory/src/source/impact_git.rs`.
- **Terra #10:** validare live de freshness pentru `CompactFileGraph` (`live_blobs` + `statat` cu `SYMLINK_NOFOLLOW` pe `(size, mtime_ns, dev:ino)` in `source/cursors.rs` + fallback bounded `verify_live_blob`), excluzand fisierele stale din cache si setand `truncated = true`.
- **Terra #11 & Opus P1-4:** `CROSS JOIN` indexat cu `ORDER BY path_key ASC` (zero SQLite temp B-tree), detectie trunchiere `LIMIT cap+1` si propagare explicita de eroare/deadline; extras in `crates/myelum-memory/src/store/cache_compact_graph.rs` (`341` prod LOC) ca toate modulele noi sa ramana `<= 450` prod LOC.
- **Terra #12:** pastrarea simbolurilor cerute de 2 caractere (`--error-symbol`) in `cache_compact_graph.rs` si `core/impact_fault.rs`.
- **Terra #13:** trimming respectand bugetul pentru `rootCandidates` reverse in `core/impact_blast.rs`.

---

## 5. Poarta finala de verificare (`d99d4a5`)

Toate verificarile din `AGENTS.md` + securitate + reproductibilitate au trecut curat la `d99d4a5`:

1. `cargo fmt --all -- --check`: **PASS**
2. `cargo clippy --offline --workspace --all-targets -- -D warnings`: **PASS** (`0` warnings)
3. `cargo clippy --offline -p myelum-cli --no-default-features --all-targets -- -D warnings`: **PASS** (`0` warnings)
4. `cargo nextest run --offline --workspace`: **900 passed, 0 failed, 2 skipped** (`3.87s`)
   - *Clarificare transparenta pentru cele 2 teste `skipped` (pre-existente in codul legacy, neatinse de RSI):*
     - `crates/myelum-memory/tests/conformance_source_l2.rs:338` (`#[ignore = "timing gate; run with --run-ignored"]`)
     - `crates/myelum-memory/src/source/paths/unix_walk.rs:167` (`#[ignore = "A5 comparison benchmark"]`)
5. `cargo test --offline -p myelum-cli --no-default-features`: **97 passed, 0 failed** (`51 + 18 + 5 + 3 + 20`)
6. `cargo deny --offline check`: **PASS** (`advisories ok, bans ok, licenses ok, sources ok`)
7. **Firewall air-gap** (`cargo tree --offline -p myelum-cli --no-default-features | rg 'ureq|rustls|webpki|reqwest|hyper'`): **0 matches**
8. **Integritate oracol** (`sha256sum -c tools/rsi_oracle/ORACLE.sha256`): **11/11 OK**
9. **Self-scan anticorpi pe HEAD** (`./target/release/myelum guard antibodies --root .`): `blocked: false, hits: [], incomplete: false`

### Dovada 3x bit-exact pe `evaluate.py` (`--split both --baseline baseline.json --canary`)
Dupa eliminarea campurilor de wall-clock/latenta (`eval_wall_s`, `*_ms`), toate cele 3 rulari independente au produs **acelasi SHA-256**:
- Run 1 (`1.04s`): `b0e17ae5f73c7b395d3e536eb2bc909d9d36b3420384b22faafdd7b43e1e961b`
- Run 2 (`1.04s`): `b0e17ae5f73c7b395d3e536eb2bc909d9d36b3420384b22faafdd7b43e1e961b`
- Run 3 (`1.04s`): `b0e17ae5f73c7b395d3e536eb2bc909d9d36b3420384b22faafdd7b43e1e961b`

### Latente warm si dimensiune cod (`d99d4a5`)
- **Train warm:** `impact p50=9.75ms / p95=19.51ms`, `pack p50=10.22ms / p95=20.78ms`, `guard p95=10.15ms`.
- **Holdout warm:** `impact p50=10.53ms / p95=20.22ms`, `pack p50=11.15ms / p95=19.67ms`, `guard p95=74.51ms`.
- **Workspace LOC:** `60,297` prod LOC (`+7,586` fata de baseline `52,711`, `47` fisiere in `6731e3e..d99d4a5`, `0` dependente noi, `0` `unsafe` adaugat). Toate modulele **noi** introduse de RSI sunt `<= 450` prod LOC (maxim `map_scan.rs` la `450`, `submodular.rs` `443`, `guard_lexer.rs` `441`). Maximul de prod LOC din workspace a ramas neschimbat la `575` (fisierele legacy editate usor `since.rs` `519`, `pack/mod.rs` `484`, `paths.rs` `473` erau deja peste 450 si raman bine sub limita hard de `600`).

---

## 6. Panel independent de 4 modele (ZERO OpenRouter)

Toti cei 4 panelisti au primit acelasi pachet auto-suficient (fara acces la repo si fara continut de holdout), rulati strict pe subscriptii locale (`claude` CLI si `agyw`):

| Panelist | Scor | Verdict | Punct forte principal | Risc principal semnalat | Pasul urmator recomandat |
|---|---:|---|---|---|---|
| **Claude Opus 5.5 (High)** | `7.0 / 10` | `SHIP_TO_REVIEW` | Disciplina reala a portilor (Iter 8 revert, canary collapse, 3x bit-exact, 18 teste de regresie). | Holdout-ul a devenit set de validare (N=28); `antibody`+`doom` dau `+0.25` din Train J; `9e641a4`+`d99d4a5` neauditate; posibil temporal-leakage de verificat la `fault@5`. | Holdout proaspat (commit-uri post-`d99d4a5` sau al doilea repo) rulat o singura data cu CI bootstrap + re-audit pe `9e641a4` si `d99d4a5`. |
| **Claude Sonnet 5.5 (High)** | `7.4 / 10` | `SHIP_TO_REVIEW` | Castiguri reale pe retrieval/packing (`fault@5` `0.105->0.745`, `pack4k` `0.269->0.549`, `imp@10` `0.327->0.510`) + igiena inginereasca solida. | Holdout-ul nu mai e sigilat (Iter 7 pastrat cu scadere la `fault@5`); 46% din castigul J vine din detectoare noi fara denominatori publicati; lipsa re-review pe fix-uri. | Ingheata `d99d4a5`, ruleaza o singura data pe un eval set nou din >= 2 repo-uri externe cu praguri scrise inainte + re-audit pe `d3eafab..d99d4a5`. |
| **Gemini 4 Neon (High)** | `8.2 / 10` | `SHIP_TO_REVIEW` | Castiguri algoritmice clare si fara `antibody`/`doom`, la p95 warm `<= 20.8ms`, cu zero deps noi, zero unsafe si inchidere reala a bug-urilor de audit. | Leakage adaptiv pe holdout mic (N=28 dintr-un singur repo); fix-urile sensibile (`statat`, TOCTOU, SQL cap) neauditate din nou; WebGL2 si scalarea cold/>10k fisiere netestate. | Audit read-only tintit pe `d3eafab..d99d4a5` + benchmark pe 2-3 repo-uri Rust nevazute de mii de fisiere (cold + warm + FP rate). |
| **Gemini 4 Hydrogen (High)** | `8.4 / 10` | `SHIP_TO_REVIEW` | Progres verificat cu revert disciplinat, invarianti grei + 3x bit-exact SHA-256, inchidere consistenta a auditului dublu (inclusiv `-111` muchii false in `map`). | Gap train/holdout si scaderea Iter 7 pe `fault@5`; lipsa re-auditului pe `cache_compact_graph.rs` + 2 teste skipped (explicate acum in sectiunea 5); WebGL2 neverificat in browser real. | Re-audit pe `d3eafab..d99d4a5` (focus `cache_compact_graph.rs` & freshness) + verificare vizuala `docs/myelum-3d-map.html` intr-un browser WebGL2 real. |

### Sinteza cinstita a celor 4 panelisti (`7.75 / 10`, `4/4 SHIP_TO_REVIEW`)
1. **Consens pe ce e bun:** cresterea pe `fault@5`, `pack4k` si `imp@10` este reala si rapida (`<= 21ms` warm p95); procesul cu canary, revert pe Iter 8, 3x bit-exact SHA-256, air-gap curat si 18 teste red-test-first pe bug-urile de audit e foarte solid.
2. **Consens pe ce lipseste inainte de merge in `main`:**
   - **Mini re-audit pe `d3eafab..d99d4a5`:** `9e641a4` si `d99d4a5` au atins cod sensibil de securitate/freshness (TOCTOU `dev/ino`, `statat`, `cache_compact_graph.rs` `cap+1`, parser diff-hunk) dupa oprirea auditurilor initiale.
   - **Validare unica out-of-repo (si verificarea ca `fault@5` nu are leakage temporal):** holdout-ul de 28 de commit-uri a fost consultat repetat in bucla RSI si a jucat rol de set de validare; o rulare unica pe 1-2 repo-uri Rust nevazute (si/sau commit-uri noi post-`d99d4a5`) + bootstrap CI va transa definitiv generalizarea si scalarea cold-start.
   - **Verificare vizuala reala a hartii 3D:** `docs/myelum-3d-map.html` a trecut `node --check`, dar merita deschisa o data in Brave/browser cu WebGL2 activ pentru a confirma vizual randarea si interactiunea.

---

## 7. Checklist de review pentru Rook (comenzi fish-safe)

Nimic nu a fost dat merge si nimic nu a fost instalat. Cand ai chef sa inspectezi rezultatul:

```fish
# 1. Verifica starea curata si istoria pe worktree
git -C /mnt/Sabrent/homelab/myelum-wt/rsi-lab status
git -C /mnt/Sabrent/homelab/myelum-wt/rsi-lab log --oneline 6731e3e^..HEAD

# 2. Inspecteaza diff-ul commit-urilor post-audit (d3eafab..d99d4a5)
git -C /mnt/Sabrent/homelab/myelum-wt/rsi-lab diff --stat d3eafab..d99d4a5

# 3. Verifica integritatea oracolului inghetat
begin; cd /mnt/Sabrent/homelab/myelum-wt/rsi-lab/tools/rsi_oracle; and sha256sum -c ORACLE.sha256; end

# 4. Deschide harta 3D offline in browser (WebGL2, 50,031B, zero retea)
/usr/bin/brave-origin /mnt/Sabrent/homelab/myelum-wt/rsi-lab/docs/myelum-3d-map.html &

# 5. (Optional, inainte de merge) ruleaza mini re-audit pe d3eafab..d99d4a5
# si un test pe un repo Rust extern cu ./target/release/myelum
```

Cand confirmi dupa review (si dupa mini re-auditul pe `d3eafab..d99d4a5` daca il vrei), putem face merge curat in `main` si instalarea binarului. Somn usor sau buna dimineata, Rook!
