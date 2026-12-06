# SPX-3204 Yul verifier

A Yul verifier for the 3,204-byte / 316-hash SPHINCS- parameter set
(n=16, h=13, d=1, k=10, a=16, z=16, w=16, l=32, T=335), with a reference signer, known-answer vectors and
Foundry gas tests.

| file | what it is |
| --- | --- |
| `yul/SpxVerifier.yul` | the verifier; comments name the specification step each block implements |
| `runtime.hex` | its deployed runtime, 1,678 bytes (solc 0.8.39, optimizer runs 1,000,000, osaka) |
| `spx.mjs` | key generation, signing and a reference verifier that counts hash calls |
| `vectors/kat.json` | 5 signatures and 14 rejected inputs (each signature field, both key words, the message, two wrong lengths, `md_9` and digit-sum failures) |
| `test/Gas.t.sol` | compiles the Yul, compares it with `runtime.hex`, runs every vector and checks the gas |

Calldata is 3,300 bytes: `pkSeed ‖ pkRoot ‖ m ‖ sig` (32 + 32 + 32 + 3,204). The call returns one word, 1 or 0.

```sh
forge test -vv          # 3 tests
npm install && node spx.mjs 0   # prints case 0 calldata; "[ true, 316 ]" on stderr
```

Measured with Foundry (revm, osaka, `isolate = false`):

| input | execution gas |
| --- | --- |
| 5 valid signatures | 54,677 to 54,693 (case 0: 54,685) |
| wrong calldata length | 38 |
| `md_9 ≠ 0` | 204 |
| WOTS digit sum ≠ 335 | 29,799 |
| any later failure | same as a valid signature |

Execution gas is the gas of the call frame. Calldata at 16 gas per byte adds 52,800 (107,477 to 107,493
in total) and the 21,000 transaction base brings it to 128,477 to 128,493. A standalone Osaka transaction
pays more, 150,840 to 151,350 measured on anvil, because the EIP-7623 calldata floor applies.
