// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.37;

/// Differential test of the query-index squeeze of LeanPcs8288VerifierV7 against a plain reference.
/// Proof vectors almost never contain a repeated index candidate, so they do not run the
/// skip-duplicate branch. Small domains make repeats common here.
/// `squeezeIndicesSorted` below is a verbatim copy of the contract's Yul function: change both together.
contract IndexSqueezeHarness {
    function run(bytes32 st0, uint256 count0, uint256 mask0) external pure returns (bytes32, uint256[] memory) {
        assembly {
            function squeezeIndicesSorted(st, count, mask) -> nextSt {
                nextSt := st
                // Fill 64 slots with sentinels above every masked query candidate.
                mstore(0x1000, not(0))
                mcopy(0x1020, 0x1000, 32)
                mcopy(0x1040, 0x1000, 64)
                mcopy(0x1080, 0x1000, 128)
                mcopy(0x1100, 0x1000, 256)
                mcopy(0x1200, 0x1000, 512)
                mcopy(0x1400, 0x1000, 1024)
                let end := 0x1000
                let target := add(0x1000, shl(5, count))
                for {} lt(end, target) {} {
                    mstore(0x00, nextSt)
                    mstore8(0x20, 0x02)
                    let h := keccak256(0x00, 33)
                    mstore8(0x20, 0x00)
                    nextSt := keccak256(0x00, 33)
                    for { let slot := 0 } and(lt(slot, 8), lt(end, target)) { slot := add(slot, 1) } {
                        let cand := and(h, mask)
                        h := shr(32, h)
                        // Fixed lower-bound search: advance by 32,16,8,4,2,1 slots.
                        let lo := 0x1000
                        lo := add(lo, mul(1024, lt(mload(add(lo, 992)), cand)))
                        lo := add(lo, mul(512, lt(mload(add(lo, 480)), cand)))
                        lo := add(lo, mul(256, lt(mload(add(lo, 224)), cand)))
                        lo := add(lo, mul(128, lt(mload(add(lo, 96)), cand)))
                        lo := add(lo, mul(64, lt(mload(add(lo, 32)), cand)))
                        lo := add(lo, mul(32, lt(mload(lo), cand)))
                        if iszero(eq(mload(lo), cand)) {
                            mcopy(add(lo, 32), lo, sub(end, lo))
                            mstore(lo, cand)
                            end := add(end, 32)
                        }
                    }
                }
            }
            let next := squeezeIndicesSorted(st0, count0, mask0)
            let n := shl(5, count0)
            mstore(0x1800, next)
            mstore(0x1820, 0x40)
            mstore(0x1840, count0)
            mcopy(0x1860, 0x1000, n)
            return(0x1800, add(0x60, n))
        }
    }
}

contract IndexSqueezeTest {
    event log_named_uint(string key, uint256 val);
    IndexSqueezeHarness internal h = new IndexSqueezeHarness();

    function ref(bytes32 st, uint256 count, uint256 mask) internal pure returns (bytes32, uint256[] memory out, uint256 repeats) {
        out = new uint256[](count);
        uint256 n;
        while (n < count) {
            uint256 word = uint256(keccak256(abi.encodePacked(st, uint8(2))));
            st = keccak256(abi.encodePacked(st, uint8(0)));
            for (uint256 s = 0; s < 8 && n < count; s++) {
                uint256 v = (word >> (32 * s)) & mask;
                bool seen;
                for (uint256 k = 0; k < n; k++) if (out[k] == v) seen = true;
                if (seen) repeats++;
                else out[n++] = v;
            }
        }
        for (uint256 a = 1; a < count; a++) {
            for (uint256 b = a; b > 0 && out[b - 1] > out[b]; b--) (out[b - 1], out[b]) = (out[b], out[b - 1]);
        }
        return (st, out, repeats);
    }

    function testSqueezeMatchesReference() public {
        uint8[9] memory depths = [3, 4, 5, 6, 8, 15, 17, 19, 20];
        uint8[7] memory counts = [1, 8, 10, 19, 26, 42, 44];
        uint256 repeats;
        uint256 cases;
        for (uint256 seed = 0; seed < 40; seed++) {
            for (uint256 d = 0; d < depths.length; d++) {
                for (uint256 c = 0; c < counts.length; c++) {
                    uint256 count = counts[c];
                    if (count > (1 << depths[d])) count = 1 << depths[d];
                    bytes32 st = keccak256(abi.encode(seed, d, c));
                    (bytes32 wantSt, uint256[] memory want, uint256 rep) = ref(st, count, (1 << depths[d]) - 1);
                    (bytes32 gotSt, uint256[] memory got) = h.run(st, count, (1 << depths[d]) - 1);
                    require(gotSt == wantSt, "state");
                    require(keccak256(abi.encode(got)) == keccak256(abi.encode(want)), "indices");
                    repeats += rep;
                    cases++;
                }
            }
        }
        emit log_named_uint("cases", cases);
        emit log_named_uint("repeated candidates skipped", repeats);
        require(repeats > 1000, "repeat branch not exercised");
    }
}
