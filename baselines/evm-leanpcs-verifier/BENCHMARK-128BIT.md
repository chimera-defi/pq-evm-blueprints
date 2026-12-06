# W3-B Milestone 2: 128-Bit Production Soundness & Glamsterdam Gas Benchmarks

**Contracts & Artifacts:**
- Verifier: `LeanPcs8288Verifier` (`runtimeByteLength = 10,134` bytes, `initcode = 10,160` bytes, `solc 0.8.37 --via-ir --optimize-runs 3000 --evm-version osaka`)
- PQ Privacy Pool: `PqPrivacyPool8288` (`runtimeByteLength = 4,035` bytes, `initcode = 4,339` bytes)
- Field: `KoalaBear` ($p = 2^{31} - 2^{24} + 1 = 2130706433$), $\mathbb{F}_{p^5} = \mathbb{F}_p[X]/(X^5 + X^2 - 1)$, $|\mathbb{F}_{p^5}| \approx 2^{154.948}$, SWAR packed `5 × 32`-bit limbs in a single `uint256`.
- Artifacts: `artifacts/leanpcs-8288-128bit.evm-artifact.v1.json`, `artifacts/leanpcs-8288.evm-artifact.v1.json`, `artifacts/pq-privacy-pool.evm-artifact.v1.json`, `artifacts/vectors.json`

---

## 1. Soundness Analysis (`src/soundness.mjs`)

### Why M1 Was Toy & Why $\mu_0 = 18$ Is the `KoalaBear^5` Sweet Spot
- **M1 Baseline (`M1_TOY`):** $\mu_0 = 12$, rate `1/8`, queries `[4, 3, 2]`, `powBits = 16` achieves only **`21.81` MCA bits** (`18.44` Johnson bits) — strictly a functional prototype.
- **Schwartz-Zippel Ceiling on `KoalaBear^5`:** With $|\mathbb{F}_{p^5}| = p^5 \approx 2^{154.948}$ and folding factor $k = 4$, the Round 0 folding proximity Schwartz-Zippel term is $(2^k \cdot |D_0|) / p^5$:
  - At $\mu_0 = 20, \rho_0 = 1/8 \implies |D_0| = 2^{23}$: $\text{foldSZ}_0 = 154.948 - 27 = 127.948 < 128$ bits.
  - At **$\mu_0 = 18$**, $\rho_0 = 1/8 \implies |D_0| = 2^{21}$ (`foldSZ_0 = 129.94` bits) and $\rho_0 = 1/16 \implies |D_0| = 2^{22}$ (`foldSZ_0 = 128.94` bits), keeping **all** union-bound Schwartz-Zippel and query errors strictly $\ge 128$ bits.

### Profile 1: `MCA-128` (Conjectured Mutual Correlated Agreement, `profileId = 1`, Default `verify8288Batch`)
- **Parameters:** $\mu_0 = 18$, $k = 4$, 3 folding rounds ($18 \to 14 \to 10 \to 6$), rate shift `1/8 -> 1/16 -> 1/32`, `powBits = 22`, `queries = [36, 27, 22]` (85 coset openings = 1,360 evaluations), `finalVars = 6` (64 final polynomial coefficients + 6 final sumcheck steps).
- **Total Union-Bound Soundness:** **`128.22` bits** (`totalSzBits = 129.74` bits, `meetsMca128 = true`).

| Round $r$ | $\mu_r$ | Domain $\|D_r\|$ | Rate $\rho_r$ | Queries $q_r$ | PoW Bits | MCA Query Bits | Fold SZ Bits | OOD SZ Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 18 | $2^{21}$ | `1/8` | 36 | 22 | `130.00` | `129.94` | `136.94` |
| 1 | 14 | $2^{18}$ | `1/16` | 27 | 22 | `130.00` | `132.94` | `140.94` |
| 2 | 10 | $2^{15}$ | `1/32` | 22 | 22 | `132.00` | `135.94` | `144.94` |

### Profile 2: `Johnson-128` (Proven List-Decoding $1 - \sqrt{\rho}$, `profileId = 2`, `verify8288BatchProfile`)
- **Parameters:** $\mu_0 = 18$, $k = 4$, 3 folding rounds ($18 \to 14 \to 10 \to 6$), rate shift `1/16 -> 1/32 -> 1/64`, `powBits = 22`, `queries = [56, 45, 37]` (138 coset openings = 2,208 evaluations), `finalVars = 6`.
- **Total Union-Bound Soundness:** **`128.61` bits** (`totalSzBits = 128.75` bits, `meetsJohnson128 = true`).

| Round $r$ | $\mu_r$ | Domain $\|D_r\|$ | Rate $\rho_r$ | Queries $q_r$ | PoW Bits | Johnson Query Bits | Fold SZ Bits | OOD SZ Bits |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 18 | $2^{22}$ | `1/16` | 56 | 22 | `134.00` | `128.94` | `136.94` |
| 1 | 14 | $2^{19}$ | `1/32` | 45 | 22 | `134.50` | `131.94` | `140.94` |
| 2 | 10 | $2^{16}$ | `1/64` | 37 | 22 | `133.00` | `134.94` | `144.94` |

---

## 2. Measured Osaka/Glamsterdam EVM Gas (`forge test`, 16 gas/byte Calldata)

### `MCA-128` (`verify8288Batch`, 128.22 bits)
| Batch $B$ | Execution Gas (REVM) | Proof Bytes | ABI Calldata Bytes | Calldata Gas (16/B) | Total Glamsterdam Gas | Amortized Gas / Claim |
| --- | --- | --- | --- | --- | --- | --- |
| `1` | `5,781,837` | `53,554` | `53,700` | `859,200` | `6,641,037` | `6,641,037` |
| `32` | `5,786,854` | `53,970` | `54,116` | `865,856` | `6,652,710` | `207,897` |
| `64` | `5,784,479` | `53,362` | `53,508` | `856,128` | `6,640,607` | `103,759` |
| `128` | `5,771,472` | `53,234` | `53,380` | `854,080` | `6,625,552` | `51,762` |
| `256` | `5,790,467` | `53,522` | `53,668` | `858,688` | `6,649,155` | `25,973` |

- **True `< 25,000` gas/claim crossover batch size:** **$B^* = 266$ claims** (`ceil(6,649,155 / 25,000) = 266`).
- **Scope & `<= 1,500,000`-Gas Optimization Levers:** `LeanPcs8288Verifier.sol` benchmarks standalone `WHIR` polynomial-commitment opening verification over `KoalaBear^5` (`O(1)` in `claimCount` once claims are hashed into `depsHash`). Primary optimization levers toward `<= 1,500,000` total Glamsterdam gas (`B* <= 60`): (1) Round-0 base-field `4 B` $\mathbb{F}_p$ leaf packing (`320 B -> 64 B` cosets) & $\mathbb{F}_p$ butterflies; (2) higher PoW grinding (`22 -> 28..30` bits) cutting coset queries by `35-45%` at `>= 128.0` bits; (3) replacing per-query `fpInvP(fpPow(OMEGA, bitRev))` with `OMEGA_INV` powers / batch inversion + LUT `bitRev`; (4) stack-unrolled Karatsuba/lazy-mod `foldButterfly`; and (5) pre-sorted deduplicated query indices.

### `Johnson-128` (`verify8288BatchProfile(..., 2, ...)`, 128.61 bits)
| Batch $B$ | Execution Gas (REVM) | Proof Bytes | ABI Calldata Bytes | Calldata Gas (16/B) | Total Glamsterdam Gas | Amortized Gas / Claim |
| --- | --- | --- | --- | --- | --- | --- |
| `1` | `9,344,042` | `86,578` | `86,756` | `1,388,096` | `10,732,138` | `10,732,138` |
| `32` | `9,349,030` | `86,354` | `86,532` | `1,384,512` | `10,733,542` | `335,423` |
| `64` | `9,343,389` | `86,578` | `86,756` | `1,388,096` | `10,731,485` | `167,679` |
| `128` | `9,333,183` | `87,122` | `87,300` | `1,396,800` | `10,729,983` | `83,828` |
| `256` | `9,308,108` | `85,874` | `86,052` | `1,376,832` | `10,684,940` | `41,738` |

- **True `< 25,000` gas/claim crossover batch size:** **$B^* = 428$ claims** (`ceil(10,684,940 / 25,000) = 428`).

### Auxiliary Settlement & Privacy Pool Entrypoints
- `LeanPcs8288Verifier.indexApprovedClaims` (`B = 32`): **`13,991` execution gas** (`~437` gas/claim)
- `PqPrivacyPool8288.deposit`: **`276,261` execution gas**
- `PqPrivacyPool8288.spend2In2Out` (settled against 128-bit `MCA-128` `tload(0x8288)` batch, incl. profile + `root0` pin checks): **`126,660` execution gas**
- `LeanPcs8288Verifier.verify8288BatchCommitted` (`MCA-128`, `B = 256`, pinned `root0`): **`5,786,397` execution gas**
- `LeanPcs8288Verifier.verifyWhirOpeningPure` (`M1_TOY`, `B = 1`, no `tstore`): **`612,679` execution gas**

---

## 3. Verification Commands
- `node src/soundness.mjs` — prints soundness tables for all profiles.
- `node --test tests/leanpcs.test.mjs` — runs all 6 Node suites + all 24 Foundry Osaka EVM tests (`24 passed; 0 failed`).

---

## 4. Security Hardening (#43, #47, #53, #58)
- **#43 (DikaCream) — toy-profile downgrade & unbound `root0`:** `LeanPcs8288Verifier` is a *standalone WHIR PCS opening verifier*, not an AIR/circuit verifier: a degree-1 table `yPub0 + yPub1·x` opens validly for any `depsHash`. Fixes: `verify8288BatchProfile` rejects `profileId = 0` (`InvalidProfile()`), so the `21.81`-bit toy profile can never populate `tload(0x8288)` (pure math only via `verifyWhirOpeningPure`); `root0 = whirProof[0:32]` is recorded in transient slot `0x828b` (`verifiedCommitmentRoot()`); new `verify8288BatchCommitted(expectedRoot0, ...)` and `isClaimApprovedWithRoot(...)`. `PqPrivacyPool8288` takes a non-zero immutable `expectedCommitmentRoot` and on both spend branches requires `verifiedProfileId() >= 1` and `verifiedCommitmentRoot() == expectedCommitmentRoot`. Regression: `testPqPrivacyPool_ForgedDegree1RootReverts` (forged opening accepted by the PCS, rejected by the pool with `InvalidCommitmentRoot()`).
  - **Limitation:** with the current witness layout the table (hence `root0`) depends on the batch claims, so one immutable root pins one batch. Production deployments must pin a circuit/AIR-level commitment that constrains the table.
- **#53 (JspIIV) — payout front-running:** the recipient (`feeRecipient`, or `msg.sender` when zero) is resolved before encoding and bound into `preimageHash = keccak256(merkleRoot ‖ nf0 ‖ nf1 ‖ cm0 ‖ cm1 ‖ feeValue ‖ recipient)`; `DepClaim96` remains 96 bytes. Regressions: redirected `feeRecipient` / foreign `msg.sender` revert `ClaimNotApproved()`.
- **#47 (sh4den) / #58 (JspIIV) — Lean spec:** `W3B_MaliciousBuilder8288Sound` now uses `pre suf` binders, `DepClaim96.wf`, 96-byte alignment and an explicit Keccak-collision conclusion; `W3B_VerifierBytecodeRefinement` binds `s0.calldata = encodeCall ...`, is parameterized by `specVerify`, and requires profile `>= 1` and `root0` in `0x828b` on success; `W3B_PqPrivacyPoolConservation` is stated over `validSpendStep` / `SpendTrace`.

---

## 5. `LeanPcs8288VerifierV4` (k = 3, four rounds, 24-bit grinding per round)

Measured with `forge test -vv` (`isolate = false`, solc 0.8.37 via-ir, runs 3000, osaka; total = execution gas + 16 gas per ABI calldata byte). Runtime `18,185` B, initcode `18,211` B. Domains `2^23, 2^22, 2^20, 2^18`; queries `[22,16,14,13]` (profile 1, 65 queries) and `[44,32,28,25]` (profile 2, 129 queries); `profileId = 0` reverts `InvalidProfile()`. Vectors: `artifacts/vectors-v4.json` (6 accepted proofs, 16 reject cases); prover and replay: `src/whir-v4.mjs`.
The transcript absorbs `root0` before the public batching challenge and the out-of-domain value `yOod0` before the first folding-batch challenge.

### Profile 1, `MCA-128` (`verify8288BatchProfile(..., 1, ...)`, 128.17 bits by `node src/soundness.mjs`)
| Batch $B$ | Execution Gas (REVM) | Proof Bytes | ABI Calldata Bytes | Calldata Gas (16/B) | Total Glamsterdam Gas | Amortized Gas / Claim |
| --- | --- | --- | --- | --- | --- | --- |
| `1` | `2,072,036` | `37,680` | `37,860` | `605,760` | `2,677,796` | `2,677,796` |
| `64` | `2,067,477` | `37,520` | `37,700` | `603,200` | `2,670,677` | `41,729` |
| `64 (second depsHash)` | `2,062,746` | `37,296` | `37,476` | `599,616` | `2,662,362` | `41,599` |
| `256` | `2,062,410` | `37,456` | `37,636` | `602,176` | `2,664,586` | `10,408` |

### Profile 2, `Johnson-128` (`verify8288BatchProfile(..., 2, ...)`, 128.17 bits by `node src/soundness.mjs`)
| Batch $B$ | Execution Gas (REVM) | Proof Bytes | ABI Calldata Bytes | Calldata Gas (16/B) | Total Glamsterdam Gas | Amortized Gas / Claim |
| --- | --- | --- | --- | --- | --- | --- |
| `64` | `3,780,667` | `68,592` | `68,772` | `1,100,352` | `4,881,019` | `76,265` |
| `64 (second depsHash)` | `3,773,958` | `69,264` | `69,444` | `1,111,104` | `4,885,062` | `76,329` |

- Against the `LeanPcs8288Verifier` tables above (`B = 64`): MCA total `6,640,607` -> `2,670,677`; Johnson total `10,731,485` -> `4,881,019`.
- II-B (MCA, `<= 3,000,000`, Rung 2): measured `2,662,362` to `2,677,796` at `B = 1..256`, so the rung is met; `B* = ceil(2,677,796 / 25,000) = 108 <= 120`. Rung 3 (`<= 1,500,000`) is not met.
- II-C (Johnson, Rung 1 `<= 6,000,000`): measured `4,881,019` to `4,885,062`, met. Rung 2 (`<= 3,000,000`) is not met.
- Soundness is the calculator in `src/soundness.mjs` (profiles `V4_MCA_128`, `V4_JOHNSON_128`); the smallest single term is the round-0 fold term, `128.94` bits.
- Reproduce: `cd baselines/evm-leanpcs-verifier && node --test tests/leanpcs-v4.test.mjs && forge test -vv`.

---

## 6. `LeanPcs8288VerifierV6` (same proofs and profiles as V4)

Measured with `forge test --match-contract V6Gas -vv` (`isolate = false`, solc 0.8.37 via-ir, runs 3000, osaka; total = execution gas + 16 gas per ABI calldata byte). Runtime `21,084` B, initcode `21,110` B. V6 accepts the proofs of section 5 (`artifacts/vectors-v4.json`, same transcript order) and rejects the same 16 reject cases with the same codes. Soundness is that of section 5 (`V4_MCA_128`, `V4_JOHNSON_128`: 128.17 bits).

### Profile 1, `MCA-128`
| Batch $B$ | Execution Gas (REVM) | Proof Bytes | ABI Calldata Bytes | Calldata Gas (16/B) | Total Glamsterdam Gas | Amortized Gas / Claim |
| --- | --- | --- | --- | --- | --- | --- |
| `1` | `1,645,020` | `37,680` | `37,860` | `605,760` | `2,250,780` | `2,250,780` |
| `64` | `1,640,674` | `37,520` | `37,700` | `603,200` | `2,243,874` | `35,060` |
| `64 (second depsHash)` | `1,636,306` | `37,296` | `37,476` | `599,616` | `2,235,922` | `34,936` |
| `256` | `1,635,721` | `37,456` | `37,636` | `602,176` | `2,237,897` | `8,741` |

### Profile 2, `Johnson-128`
| Batch $B$ | Execution Gas (REVM) | Proof Bytes | ABI Calldata Bytes | Calldata Gas (16/B) | Total Glamsterdam Gas | Amortized Gas / Claim |
| --- | --- | --- | --- | --- | --- | --- |
| `64` | `2,896,795` | `68,592` | `68,772` | `1,100,352` | `3,997,147` | `62,455` |
| `64 (second depsHash)` | `2,889,141` | `69,264` | `69,444` | `1,111,104` | `4,000,245` | `62,503` |

- Against V4 at `B = 64`: MCA total `2,670,677` -> `2,243,874` (-426,803), Johnson total `4,881,019` -> `3,997,147`.
- II-B (MCA, `<= 3,000,000`, Rung 2): measured `2,235,922` to `2,250,780`, met; `B* = ceil(2,250,780 / 25,000) = 91 <= 120`. Rung 3 (`<= 1,500,000`) is not met.
- II-C (Johnson, Rung 1 `<= 6,000,000`): measured `3,997,147` to `4,000,245`, met. Rung 2 (`<= 3,000,000`) is not met.
- Reproduce: `cd baselines/evm-leanpcs-verifier && forge test --match-contract V6Gas -vv`.

---

## 7. Neon `V6_PR122` against `LeanPcs8288VerifierV6` (read 2026-12-06)

The file Neon's handoff names `LeanPcs8288VerifierV6_PR122.sol` (a transcription of its Drive text, not Neon's bytes) differs from section 6 in one place: it squeezes `gPub` from the initial state, before `root0` is absorbed. `gamma0` is already drawn after `yOod0` in both. Section 6 draws `gPub` after `root0` is absorbed, which is the fix asked for by upstream PR 123 (open at the time of reading). Section 6 is therefore kept as the verifier; the transcription is not added to `contracts/`.

Order of the transcript, section 6: `root0` -> `gPub` -> `zOod0` -> absorb `yOod0` -> `gamma0`. Transcription: `gPub` -> `root0` -> `zOod0` -> absorb `yOod0` -> `gamma0`.

### Upstream findings, checked in `contracts/LeanPcs8288VerifierV6.sol`

| Upstream | Finding | Where section 6 handles it |
| --- | --- | --- |
| #122 (merged) | `gamma0` drawn before `yOod0` is absorbed | `yOod0` absorbed at L847-L849, `gamma0` squeezed at L853 |
| #123 (open) | `gPub` drawn before `root0` is absorbed | `gPub` squeezed at L839, after `root0` is absorbed at L834-L836 |
| #113 (merged) | repeated query index opens the wrong leaf | `squeezeIndicesSorted` skips repeated candidates (L544-L579) |
| #43 (merged) | toy profile accepted, `root0` unpinned | `profileId` other than 1, 2 reverts `InvalidProfile()` (L148); `root0` in slot `0x828b` (L155), `verify8288BatchCommitted` (L161) |
| #17 (open) | overlapping query windows | candidates cut at 32-bit strides (`shr(shl(5, slot), h)`, L555), the mask is the tree depth (`cosetMask`, L986), below 32 bits |

### Measured with the transcription (`forge test --match-contract V6Gas -vv`, same toolchain as section 6)

The vectors were regenerated with `src/whir-v4.mjs` changed to the transcription's order (scratch copy; not committed). Runtime `21,082` B. The transcription accepts them and rejects the 16 reject cases with the same codes; the merged section 6 contract (`V6Gas`) and `V4Gas` reject them with `0x82880006` (the two orders are not interchangeable).

| Profile | $B$ | Execution Gas | Proof Bytes | Total Glamsterdam Gas |
| --- | --- | --- | --- | --- |
| `MCA-128` | `64` | `1,644,869` | `37,648` | `2,250,117` |
| `MCA-128` | `64 (second depsHash)` | `1,635,613` | `37,392` | `2,236,765` |
| `MCA-128` | `1` | `1,635,355` | `37,616` | `2,240,091` |
| `MCA-128` | `256` | `1,642,140` | `37,296` | `2,241,756` |
| `Johnson-128` | `64` | `2,871,179` | `68,784` | `3,974,603` |
| `Johnson-128` | `64 (second depsHash)` | `2,882,921` | `68,496` | `3,981,737` |

- At `B = 64` (first `depsHash`) the transcription measures `2,250,117` (MCA) and `3,974,603` (Johnson) against section 6's `2,243,874` (+6,243) and `3,997,147` (-22,544). The order changes which queries are sampled, so proof bytes and execution gas differ between the two (Johnson execution `2,871,179` against `2,896,795`); the runtime differs by 2 B (`21,082` against `21,084`).
- Neon's handoff claims `2,218,702` (MCA) and `3,957,424` (Johnson) with vectors of `36,688` B and `67,184` B. Not reproduced: this prover gives `37,296` to `37,648` B and `68,496` to `68,784` B for the same verifier code. The difference is in the proofs, not the contract.
- Soundness: `node src/soundness.mjs` prints, for `V4 MCA-128`, SZ `128.21` and MCA `128.17` total bits, and for `V4 Johnson-128`, SZ `128.21`, MCA `128.21` and Johnson `128.17`; the parameters are unchanged by the order.
- Rung check unchanged from section 6: II-B Rung 2 (`<= 3,000,000`) met; II-C Rung 1 (`<= 6,000,000`) met, Rung 2 (`<= 3,000,000`) not met.

---

## 8. `LeanPcs8288VerifierV7` (30-bit grinding, fewer queries, measured 2026-12-06)

Measured with `forge test --match-contract V7Gas -vv` (`isolate = false`, solc 0.8.37 via-ir, runs 3000, osaka; total = execution gas + 16 gas per ABI calldata byte). Runtime `22,083` B, initcode `22,109` B (limit `24,576`). V7 has its own parameters and transcript label (`leanPCS-WHIR-KoalaBear5-v7`), so it has its own proofs, `artifacts/vectors-v7.json` (prover `src/whir-v7.mjs`); it rejects the proofs of section 5. The suite has six accepted proofs and 16 reject cases, built the same way as section 5; each reject case must return the error code the reference `replay()` gives.

| | Section 5 / 6 (`V4_*`) | V7 (`V7_*`) |
| --- | --- | --- |
| Grinding per round | 24 bits | 30 bits |
| `logDomains` | `[23, 22, 20, 18]` | `[23, 22, 20, 20]` |
| Queries, `MCA-128` | `[22, 16, 14, 13]` | `[21, 15, 13, 10]` |
| Queries, `Johnson-128` | `[44, 32, 28, 25]` | `[42, 30, 26, 19]` |
| `node src/soundness.mjs`, `MCA-128` | SZ `128.21`, MCA `128.17` | SZ `128.13`, MCA `128.08` |
| `node src/soundness.mjs`, `Johnson-128` | SZ `128.21`, MCA `128.21`, Johnson `128.17` | SZ `128.13`, MCA `128.13`, Johnson `128.07` |

### Profile 1, `MCA-128`
| Batch $B$ | Execution Gas (REVM) | Proof Bytes | ABI Calldata Bytes | Calldata Gas (16/B) | Total Glamsterdam Gas | Amortized Gas / Claim |
| --- | --- | --- | --- | --- | --- | --- |
| `1` | `1,142,782` | `35,440` | `35,620` | `569,920` | `1,712,702` | `1,712,702` |
| `64` | `1,145,596` | `35,824` | `36,004` | `576,064` | `1,721,660` | `26,901` |
| `64 (second depsHash)` | `1,141,243` | `35,248` | `35,428` | `566,848` | `1,708,091` | `26,689` |
| `256` | `1,138,597` | `34,928` | `35,108` | `561,728` | `1,700,325` | `6,642` |

### Profile 2, `Johnson-128`
| Batch $B$ | Execution Gas (REVM) | Proof Bytes | ABI Calldata Bytes | Calldata Gas (16/B) | Total Glamsterdam Gas | Amortized Gas / Claim |
| --- | --- | --- | --- | --- | --- | --- |
| `64` | `1,903,865` | `63,632` | `63,812` | `1,020,992` | `2,924,857` | `45,701` |
| `64 (second depsHash)` | `1,901,576` | `63,344` | `63,524` | `1,016,384` | `2,917,960` | `45,594` |

- Against V6, worst vector of each profile: MCA `2,250,780` -> `1,721,660` (-23.5%), Johnson `4,000,245` -> `2,924,857` (-26.9%). At `B = 64` (first `depsHash`): MCA `2,243,874` -> `1,721,660`, Johnson `3,997,147` -> `2,924,857`.
- II-C (Johnson, Rung 2 `<= 3,000,000`): measured `2,917,960` and `2,924,857`, met on both vectors.
- II-B (MCA): Rung 2 (`<= 3,000,000`) met, `B* = ceil(1,721,660 / 25,000) = 69 <= 120`. Rung 3 (`<= 1,500,000`) is not met: measured `1,700,325` to `1,721,660`.
- Where it comes from: with the section 5 parameters and proofs, the code changes up to commit `b0706c0` measured `1,847,593` (MCA worst) and `3,204,606` (Johnson worst); the parameters and one more kernel pass give the rest. Calldata is `1,020,992` of the Johnson total and is mostly Merkle siblings.
- Soundness is re-derived with `node src/soundness.mjs` (profiles `V7_MCA_128`, `V7_JOHNSON_128`); every query count is the smallest that keeps its total at or above 128.0 in that model except Johnson round 0, where 41 gives `128.01` and 42 is kept. The model is the one of section 1: grinding bits are added to each round's query term, and the Johnson profile uses the same fold term as the MCA profile. The last round keeps the `2^20` domain (rate `1/2048`), which is why it needs fewer queries.
- Prover cost of the 30-bit grinding: `22` to `143` s per proof on 12 threads of a shared host (4-way AVX2 Keccak in `src/whir-v4-helper.c`, lowest nonce, about 47M hashes/s), against `9` to `16` s for section 5 on 4 threads.
- Test vectors: the section 5 proofs commit `a + b*X`, which is constant after the first fold, so rounds 1 to 3 see equal values in every coset and a verifier with a wrong butterfly passes them. All V7 proofs commit a polynomial with 8 non-zero coefficients. `artifacts/vectors-v4-wide.json` holds two such proofs for the section 5 parameters; V6 accepts them (`test/WideWitness.t.sol`). `test/IndexSqueeze.t.sol` checks the query-index squeeze against a plain reference on 2,520 cases with 22,373 repeated candidates, a branch no proof vector reaches.
- Reproduce: `cd baselines/evm-leanpcs-verifier && node src/soundness.mjs && forge test -vv` (11 tests); vectors: `OMP_NUM_THREADS=12 node src/whir-v7.mjs --suite`.
