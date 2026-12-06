// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title LeanPcs8288VerifierV4
/// @notice High-throughput >= 128-bit EIP-8288 + leanPCS (WHIR over KoalaBear^5) batch verifier (V4: k=3, 4 rounds).
/// @dev Targets Challenge II-B (MCA-128 Rung 2 <= 3.0M) and II-C (Johnson-128 Rung 1 <= 6.0M; Rung 2 <= 3.0M is not met):
/// 1. k=3 (size-8 cosets, 7 butterflies vs 15) across 4 folding rounds (18 -> 15 -> 12 -> 9 -> 6, finalVars=6).
/// 2. Round-0 single-word (32 B) F_p coset leaves: zero calldatacopy, 1-word keccak256, 5-opcode SWAR8 canonicality check, 4x 2-MUL Stage-0 butterflies.
/// 3. Rate-shifted 128-bit schedule: logDomains=[23,22,20,18] (1/32->1/128->1/256->1/512), powBits=24:
///    - PROFILE_MCA_128 (1): queries=[22,16,14,13] (65 total), 128.173-bit MCA union bound.
///    - PROFILE_JOHNSON_128 (2): queries=[44,32,28,25] (129 total), 128.169-bit unconditional Johnson union bound.
/// 4. Zero-SWAR fused 5-MUL pinwheel foldButterfly5 + direct unpacked evalPowKernelBaseOpt + 2W8 block-Horner evalFinalPoly2W8.
/// 5. Non-overlapping 32-bit query window slicing (fixes PR #17) + sorted distinct insertion (fixes PR #113, zero-sort multiproof).
/// 6. Hardened #43 transient storage bindings (rejects toy profile, pins root0 in 0x828b).
contract LeanPcs8288VerifierV4 {
    uint256 internal constant SLOT_DEPS_HASH = 0x8288;
    uint256 internal constant SLOT_CLAIM_COUNT = 0x8289;
    uint256 internal constant SLOT_PROFILE_ID = 0x828a;
    uint256 internal constant SLOT_ROOT0 = 0x828b;

    uint8 public constant PROFILE_MCA_128 = 1;
    uint8 public constant PROFILE_JOHNSON_128 = 2;

    uint256 internal constant P = 2130706433; // 2^31 - 2^24 + 1 = 0x7f000001
    uint256 internal constant TWO_P = 4261412866;
    uint256 internal constant P5 = 0x0000000000000000000000007f0000017f0000017f0000017f0000017f000001;
    uint256 internal constant BIAS5 = 0x00000000000000000000000000ffffff00ffffff00ffffff00ffffff00ffffff;
    uint256 internal constant SIGN5 = 0x0000000000000000000000008000000080000000800000008000000080000000;
    uint256 internal constant BIAS8 = 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff;
    uint256 internal constant SIGN8 = 0x8000000080000000800000008000000080000000800000008000000080000000;
    uint256 internal constant OFF5 = 22699549518137917445; // 5 * P * P
    uint256 internal constant MASK32 = 0xffffffff;
    uint256 internal constant MASK64 = 0xffffffffffffffff;
    uint256 internal constant MASK85 = 0x1fffffffffffffffffffff;
    uint256 internal constant MASK128 = 0xffffffffffffffffffffffffffffffff;
    uint256 internal constant BITREV4_LUT = 0xf7b3d591e6a2c480;

    // V4 domain roots: logDomains = [23, 22, 20, 18] -> depths [20, 19, 17, 15]
    uint256 internal constant OMEGA_INV_23 = 1761238261;
    uint256 internal constant OMEGA_INV_22 = 1149154590;
    uint256 internal constant OMEGA_INV_20 = 1640213611;
    uint256 internal constant OMEGA_INV_18 = 2085064165;
    uint256 internal constant OMEGA_8_23 = 1364057261;
    uint256 internal constant OMEGA_8_22 = 339671193;
    uint256 internal constant OMEGA_8_20 = 373019801;
    uint256 internal constant OMEGA_8_18 = 1168510561;
    uint256 internal constant INV_8 = 1864368129;
    uint256 internal constant INV_ZETA8_BITREV_LUT = 0x16cd01b767b1c9b100feffff00000001;

    error InvalidClaimCount();
    error InvalidProfile();
    error InvalidWhirProof();
    error UnapprovedDepsHash();
    error InvalidClaimsBlob();
    error UnapprovedCommitmentRoot();

    event BatchVerified(bytes32 indexed depsHash, uint32 indexed claimCount, uint8 profileId);
    event ClaimsIndexed(bytes32 indexed depsHash, uint32 claimCount);

    function verifiedDepsHash() external view returns (bytes32 depsHash) {
        assembly { depsHash := tload(SLOT_DEPS_HASH) }
    }

    function verifiedClaimCount() external view returns (uint256 count) {
        assembly { count := tload(SLOT_CLAIM_COUNT) }
    }

    function verifiedProfileId() external view returns (uint8 pid) {
        assembly { pid := tload(SLOT_PROFILE_ID) }
    }

    function verifiedCommitmentRoot() external view returns (bytes32 root0) {
        assembly { root0 := tload(SLOT_ROOT0) }
    }

    function isClaimApprovedWithRoot(bytes32 claimHash, bytes32 expectedRoot0) external view returns (bool approved) {
        assembly {
            let depsHash := tload(SLOT_DEPS_HASH)
            if and(
                and(iszero(iszero(depsHash)), iszero(iszero(expectedRoot0))),
                and(eq(tload(SLOT_ROOT0), expectedRoot0), iszero(iszero(tload(SLOT_PROFILE_ID))))
            ) {
                mstore(0x00, depsHash)
                mstore(0x20, claimHash)
                approved := iszero(iszero(tload(keccak256(0x00, 0x40))))
            }
        }
    }

    function isClaimApproved(bytes32 claimHash) external view returns (bool approved) {
        assembly {
            let depsHash := tload(SLOT_DEPS_HASH)
            if iszero(iszero(depsHash)) {
                mstore(0x00, depsHash)
                mstore(0x20, claimHash)
                approved := iszero(iszero(tload(keccak256(0x00, 0x40))))
            }
        }
    }

    function indexApprovedClaims(bytes calldata claimsBlob) external {
        bytes32 depsHash;
        uint256 claimCount;
        assembly {
            depsHash := tload(SLOT_DEPS_HASH)
            claimCount := tload(SLOT_CLAIM_COUNT)
        }
        if (depsHash == bytes32(0) || claimCount == 0) revert UnapprovedDepsHash();
        if (claimsBlob.length != claimCount * 96) revert InvalidClaimsBlob();
        if (keccak256(claimsBlob) != depsHash) revert InvalidClaimsBlob();
        assembly {
            let base := claimsBlob.offset
            let end := add(base, claimsBlob.length)
            let scratch := mload(0x40)
            for { let p := base } lt(p, end) { p := add(p, 96) } {
                calldatacopy(scratch, p, 96)
                let claimHash := keccak256(scratch, 96)
                mstore(0x00, depsHash)
                mstore(0x20, claimHash)
                tstore(keccak256(0x00, 0x40), 1)
            }
        }
        emit ClaimsIndexed(depsHash, uint32(claimCount));
    }

    function verify8288Batch(
        bytes32 depsHash,
        uint32 claimCount,
        bytes calldata whirProof
    ) external returns (bool) {
        return verify8288BatchProfile(depsHash, claimCount, PROFILE_MCA_128, whirProof);
    }

    function verify8288BatchProfile(
        bytes32 depsHash,
        uint32 claimCount,
        uint8 profileId,
        bytes calldata whirProof
    ) public returns (bool) {
        if (claimCount == 0 || depsHash == bytes32(0)) revert InvalidClaimCount();
        if (profileId != PROFILE_MCA_128 && profileId != PROFILE_JOHNSON_128) revert InvalidProfile();
        assembly {
            mstore(0x9000, depsHash)
            mstore(0x9020, claimCount)
            mstore(0x9040, profileId)
        }
        bool ok = _verifyWhirV4Calldata(depsHash, claimCount, profileId, whirProof);
        if (!ok) revert InvalidWhirProof();
        assembly {
            let d := mload(0x9000)
            let c := mload(0x9020)
            let p := mload(0x9040)
            let r0 := mload(0x9060)
            tstore(SLOT_DEPS_HASH, d)
            tstore(SLOT_CLAIM_COUNT, c)
            tstore(SLOT_PROFILE_ID, p)
            tstore(SLOT_ROOT0, r0)
            mstore(0x00, p)
            log3(0x00, 0x20, 0x967bfbbeedc0cbd7d11e0ba26820807d3e08f9814aee0be61611dbc1f1e59d6e, d, c)
            mstore(0x00, 1)
            return(0x00, 0x20)
        }
    }

    function verify8288BatchCommitted(
        bytes32 expectedRoot0,
        bytes32 depsHash,
        uint32 claimCount,
        uint8 profileId,
        bytes calldata whirProof
    ) external returns (bool) {
        if (whirProof.length < 32 || bytes32(whirProof[0:32]) != expectedRoot0) revert UnapprovedCommitmentRoot();
        return verify8288BatchProfile(depsHash, claimCount, profileId, whirProof);
    }

    function _verifyWhirV4Calldata(
        bytes32 depsHash,
        uint32 claimCount,
        uint8 profileId,
        bytes calldata whirProof
    ) internal pure returns (bool ok) {
        assembly {
            // Fixed disjoint memory map (all < 0x9000):
            // 0x00..0x3f : Keccak scratchpad
            // 0x80..0xff : transcript/header scratch
            // 0x100..0x19f : raw coset leaf buffer (160B in r=1,2,3; r=0 stays in register!)
            // 0x240..0x2bf : 4 * 32B coset fold buffer
            // 0x440..0x67f : allAlphas[0..17] (18 * 32B)
            // 0x6c0..0x73f : oodPoints[0..3] (4 * 32B)
            // 0x740..0x7bf : gammas[0..3] (4 * 32B)
            // 0x7c0..0x8ff : gammaPub, cdEnd, cFinal, curRoot, claim, state, yOodNext, nextRoot, yPub0, yPub1
            // 0xaa0..0xb1f : q0, q1, q2, q3
            // 0x1000..0x17ff : qIndices[0..63] (strictly ascending)
            // 0x1800..0x1fff : shiftPts0[0..63]
            // 0x2000..0x27ff : shiftPts1[0..63]
            // 0x2800..0x2fff : shiftPts2[0..63]
            // 0x3000..0x37ff : shiftPts3[0..63]
            // 0x3800..0x3fff : activeIdx[0..63]
            // 0x4200..0x49ff : activeHash[0..63]
            // 0x4c00..0x53ff : foldedVals[0..63]
            // 0x5600..0x5dff : finalCoeffs[0..63]
            // 0x5e00..0x63ff : finalCoeffs absorb scratch
            // 0x6400..0x65df : roundAlphasPinwheel[0..2] (each 5 words = 0xa0 bytes)
            // 0x6700..0x70ff : invTables (up to 5 chunks * 16 words)
            // 0x7100..0x7aff : ptTables (up to 5 chunks * 16 words)
            // 0x7b00..0x8aff : finalCoeffs2W[0..63] (each 2 words: 85-bit + 128-bit)
            // 0x8b00..0x8f7f : allAlphas2W[0..17] (each 2 words: 85-bit + 128-bit)

            function fpPow2Exp(base, logExp) -> res {
                res := base
                for { let i := 0 } lt(i, logExp) { i := add(i, 1) } {
                    res := mulmod(res, res, P)
                }
            }

            function buildRadix16Tables(base, depth, tableMem) {
                let numChunks := shr(2, add(depth, 3))
                for { let c := 0 } lt(c, numChunks) { c := add(c, 1) } {
                    let rem := sub(depth, shl(2, c))
                    let width := 4
                    if lt(rem, 4) { width := rem }
                    let shift := sub(rem, width)
                    let step := fpPow2Exp(base, shift)
                    let sz := shl(width, 1)
                    let chunkPtr := add(tableMem, shl(9, c))
                    let wShift := sub(4, width)
                    let cur := 1
                    for { let k := 0 } lt(k, sz) { k := add(k, 1) } {
                        let revK := shr(wShift, and(shr(shl(2, k), BITREV4_LUT), 0xf))
                        mstore(add(chunkPtr, shl(5, revK)), cur)
                        cur := mulmod(cur, step, P)
                    }
                }
            }

            // V4 depths are 20, 19, 17 (5 chunks) and 15 (4 chunks)
            function lookupRadix16(tableMem, qIdx, numChunks) -> res {
                res := mload(add(tableMem, shl(5, and(qIdx, 0xf))))
                res := mulmod(res, mload(add(add(tableMem, 0x200), shl(5, and(shr(4, qIdx), 0xf)))), P)
                res := mulmod(res, mload(add(add(tableMem, 0x400), shl(5, and(shr(8, qIdx), 0xf)))), P)
                res := mulmod(res, mload(add(add(tableMem, 0x600), shl(5, and(shr(12, qIdx), 0xf)))), P)
                if eq(numChunks, 5) {
                    res := mulmod(res, mload(add(add(tableMem, 0x800), shl(5, shr(16, qIdx)))), P)
                }
            }

            function fp5Add(a, b) -> r {
                let s := add(a, b)
                let borrow := shr(31, and(add(s, BIAS5), SIGN5))
                r := sub(s, mul(borrow, P))
            }

            function fp5Sub(a, b) -> r {
                let s := sub(add(a, P5), b)
                let borrow := shr(31, and(add(s, BIAS5), SIGN5))
                r := sub(s, mul(borrow, P))
            }

            function fp5Scale(a, s) -> r {
                let r0 := mulmod(and(a, MASK32), s, P)
                let r1 := mulmod(and(shr(32, a), MASK32), s, P)
                let r2 := mulmod(and(shr(64, a), MASK32), s, P)
                let r3 := mulmod(and(shr(96, a), MASK32), s, P)
                let r4 := mulmod(shr(128, a), s, P)
                r := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
            }

            function fp5MulPinwheelFromMem(aPtr, b0, b1, b2, b3, b4) -> r {
                let b01 := or(b0, shl(64, b1))
                let b34 := or(b3, shl(64, b4))
                let p0 := mul(mload(aPtr), or(b01, shl(128, b2)))
                let p1 := mul(mload(add(aPtr, 0x20)), b34)
                let p2 := mul(mload(add(aPtr, 0x40)), or(b2, shl(64, b34)))
                let p3 := mul(mload(add(aPtr, 0x60)), b01)
                let m22 := mul(mload(add(aPtr, 0x80)), b2)
                let wLo := add(add(p0, shl(128, p3)), shl(192, p1))
                let wHi := add(add(p2, shr(128, p1)), shr(192, p3))
                let c4 := add(add(and(shr(64, p1), MASK64), and(shr(128, p3), MASK64)), m22)
                let c5 := and(wHi, MASK64)
                let c6 := and(shr(64, wHi), MASK64)
                let c7 := and(shr(128, wHi), MASK64)
                let c8 := shr(192, wHi)
                let r0 := mod(sub(add(add(OFF5, and(wLo, MASK64)), c5), c8), P)
                let r1 := mod(add(and(shr(64, wLo), MASK64), c6), P)
                let r2 := mod(add(sub(add(OFF5, and(shr(128, wLo), MASK64)), c5), add(c7, c8)), P)
                let r3 := mod(add(sub(add(OFF5, shr(192, wLo)), c6), c8), P)
                let r4 := mod(sub(add(OFF5, c4), c7), P)
                r := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
            }

            function fp5Mul(a, b) -> r {
                let a01 := or(and(a, MASK32), shl(64, and(shr(32, a), MASK32)))
                let a2 := and(shr(64, a), MASK32)
                let a34 := or(and(shr(96, a), MASK32), shl(64, shr(128, a)))
                let b01 := or(and(b, MASK32), shl(64, and(shr(32, b), MASK32)))
                let b2 := and(shr(64, b), MASK32)
                let b34 := or(and(shr(96, b), MASK32), shl(64, shr(128, b)))
                let p0 := mul(a01, or(b01, shl(128, b2)))
                let p1 := mul(or(a01, shl(128, a2)), b34)
                let p2 := mul(a34, or(b2, shl(64, b34)))
                let p3 := mul(or(a2, shl(64, a34)), b01)
                let m22 := mul(a2, b2)
                let wLo := add(add(p0, shl(128, p3)), shl(192, p1))
                let wHi := add(add(p2, shr(128, p1)), shr(192, p3))
                let c4 := add(add(and(shr(64, p1), MASK64), and(shr(128, p3), MASK64)), m22)
                let c5 := and(wHi, MASK64)
                let c6 := and(shr(64, wHi), MASK64)
                let c7 := and(shr(128, wHi), MASK64)
                let c8 := shr(192, wHi)
                let r0 := mod(sub(add(add(OFF5, and(wLo, MASK64)), c5), c8), P)
                let r1 := mod(add(and(shr(64, wLo), MASK64), c6), P)
                let r2 := mod(add(sub(add(OFF5, and(shr(128, wLo), MASK64)), c5), add(c7, c8)), P)
                let r3 := mod(add(sub(add(OFF5, shr(192, wLo)), c6), c8), P)
                let r4 := mod(sub(add(OFF5, c4), c7), P)
                r := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
            }

            // 2-MUL Stage-0 butterfly for base-field F_p inputs u, v in [0, P-1]
            function foldStage0Fp(u, v, yInv, a0W0, a0W1) -> r {
                let s := add(u, v)
                let t := mod(sub(add(mul(sub(add(u, P), v), yInv), TWO_P), s), P)
                let p012 := mul(a0W0, t)
                let p34 := mul(a0W1, t)
                let r0 := mod(add(and(p012, MASK85), s), P)
                let r1 := mod(and(shr(85, p012), MASK85), P)
                let r2 := mod(shr(170, p012), P)
                let r3 := mod(and(p34, MASK128), P)
                let r4 := mod(shr(128, p34), P)
                r := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
            }

            // Zero-SWAR fused 5-MUL pinwheel butterfly
            function foldButterfly5(u, v, yInv, aPtr) -> r {
                let u0 := and(u, MASK32)
                let v0 := and(v, MASK32)
                let s0 := add(u0, v0)
                let t0 := mod(sub(add(mul(sub(add(u0, P), v0), yInv), TWO_P), s0), P)
                let u1 := and(shr(32, u), MASK32)
                let v1 := and(shr(32, v), MASK32)
                let s1 := add(u1, v1)
                let t1 := mod(sub(add(mul(sub(add(u1, P), v1), yInv), TWO_P), s1), P)
                let u2 := and(shr(64, u), MASK32)
                let v2 := and(shr(64, v), MASK32)
                let s2 := add(u2, v2)
                let t2 := mod(sub(add(mul(sub(add(u2, P), v2), yInv), TWO_P), s2), P)
                let u3 := and(shr(96, u), MASK32)
                let v3 := and(shr(96, v), MASK32)
                let s3 := add(u3, v3)
                let t3 := mod(sub(add(mul(sub(add(u3, P), v3), yInv), TWO_P), s3), P)
                let u4 := shr(128, u)
                let v4 := shr(128, v)
                let s4 := add(u4, v4)
                let t4 := mod(sub(add(mul(sub(add(u4, P), v4), yInv), TWO_P), s4), P)
                let b01 := or(t0, shl(64, t1))
                let b34 := or(t3, shl(64, t4))
                let p0 := mul(mload(aPtr), or(b01, shl(128, t2)))
                let p1 := mul(mload(add(aPtr, 0x20)), b34)
                let p2 := mul(mload(add(aPtr, 0x40)), or(t2, shl(64, b34)))
                let p3 := mul(mload(add(aPtr, 0x60)), b01)
                let m22 := mul(mload(add(aPtr, 0x80)), t2)
                let wLo := add(add(p0, shl(128, p3)), shl(192, p1))
                let wHi := add(add(p2, shr(128, p1)), shr(192, p3))
                let c4 := add(add(and(shr(64, p1), MASK64), and(shr(128, p3), MASK64)), m22)
                let c5 := and(wHi, MASK64)
                let c6 := and(shr(64, wHi), MASK64)
                let c7 := and(shr(128, wHi), MASK64)
                let c8 := shr(192, wHi)
                let r0 := mod(sub(add(add(OFF5, add(s0, and(wLo, MASK64))), c5), c8), P)
                let r1 := mod(add(add(s1, and(shr(64, wLo), MASK64)), c6), P)
                let r2 := mod(add(sub(add(OFF5, add(s2, and(shr(128, wLo), MASK64))), c5), add(c7, c8)), P)
                let r3 := mod(add(sub(add(OFF5, add(s3, shr(192, wLo))), c6), c8), P)
                let r4 := mod(sub(add(OFF5, add(s4, c4)), c7), P)
                r := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
            }

            function sampleFp5(h) -> w {
                let m50 := 0x3ffffffffffff
                let l0 := mod(and(h, m50), P)
                let l1 := mod(and(shr(50, h), m50), P)
                let l2 := mod(and(shr(100, h), m50), P)
                let l3 := mod(and(shr(150, h), m50), P)
                let l4 := mod(and(shr(200, h), m50), P)
                w := or(l0, or(shl(32, l1), or(shl(64, l2), or(shl(96, l3), shl(128, l4)))))
            }

            function readFp5(ptr, endPtr) -> w, nextPtr, good {
                nextPtr := add(ptr, 20)
                if gt(nextPtr, endPtr) { leave }
                w := shr(96, calldataload(ptr))
                if or(and(w, SIGN5), and(add(w, BIAS5), SIGN5)) { leave }
                good := 1
            }

            function squeezeFp5(st) -> w, nextSt {
                mstore(0x00, st)
                mstore8(0x20, 0x01)
                let h := keccak256(0x00, 33)
                mstore8(0x20, 0x00)
                nextSt := keccak256(0x00, 33)
                w := sampleFp5(h)
            }

            function squeezeIndicesSorted(st, count, mask) -> nextSt {
                nextSt := st
                let found := 0
                let bloom := 0
                for {} lt(found, count) {} {
                    mstore(0x00, nextSt)
                    mstore8(0x20, 0x02)
                    let h := keccak256(0x00, 33)
                    mstore8(0x20, 0x00)
                    nextSt := keccak256(0x00, 33)
                    for { let slot := 0 } and(lt(slot, 8), lt(found, count)) { slot := add(slot, 1) } {
                        let cand := and(shr(shl(5, slot), h), mask)
                        let bit := shl(and(cand, 0xff), 1)
                        let dup := 0
                        if and(bloom, bit) {
                            for { let k := 0 } lt(k, found) { k := add(k, 1) } {
                                if eq(mload(add(0x1000, shl(5, k))), cand) {
                                    dup := 1
                                    break
                                }
                            }
                        }
                        if iszero(dup) {
                            bloom := or(bloom, bit)
                            let j := found
                            for {} gt(j, 0) {} {
                                let prev := mload(add(0x1000, shl(5, sub(j, 1))))
                                if iszero(gt(prev, cand)) { break }
                                mstore(add(0x1000, shl(5, j)), prev)
                                j := sub(j, 1)
                            }
                            mstore(add(0x1000, shl(5, j)), cand)
                            found := add(found, 1)
                        }
                    }
                }
            }

            function verifyMultiproofSorted(root, depth, numQ, ptr, endPtr) -> nextPtr, good {
                if gt(add(ptr, 2), endPtr) { leave }
                let numSib := shr(240, calldataload(ptr))
                let sibPtr := add(ptr, 2)
                let sibEnd := add(sibPtr, shl(5, numSib))
                if gt(sibEnd, endPtr) { leave }
                let activeLen := numQ
                for { let d := 0 } lt(d, depth) { d := add(d, 1) } {
                    let outLen := 0
                    let i := 0
                    for {} lt(i, activeLen) {} {
                        let idx := mload(add(0x3800, shl(5, i)))
                        let h := mload(add(0x4200, shl(5, i)))
                        let parent := shr(1, idx)
                        let hasSib := 0
                        if lt(add(i, 1), activeLen) {
                            let nextIdx := mload(add(0x3800, shl(5, add(i, 1))))
                            if eq(shr(1, nextIdx), parent) {
                                hasSib := 1
                                mstore(0x00, h)
                                mstore(0x20, mload(add(0x4200, shl(5, add(i, 1)))))
                                mstore(add(0x3800, shl(5, outLen)), parent)
                                mstore(add(0x4200, shl(5, outLen)), keccak256(0x00, 0x40))
                                outLen := add(outLen, 1)
                                i := add(i, 2)
                            }
                        }
                        if iszero(hasSib) {
                            if iszero(lt(sibPtr, sibEnd)) { leave }
                            let sib := calldataload(sibPtr)
                            sibPtr := add(sibPtr, 32)
                            switch and(idx, 1)
                            case 0 {
                                mstore(0x00, h)
                                mstore(0x20, sib)
                            }
                            default {
                                mstore(0x00, sib)
                                mstore(0x20, h)
                            }
                            mstore(add(0x3800, shl(5, outLen)), parent)
                            mstore(add(0x4200, shl(5, outLen)), keccak256(0x00, 0x40))
                            outLen := add(outLen, 1)
                            i := add(i, 1)
                        }
                    }
                    activeLen := outLen
                }
                if or(iszero(eq(sibPtr, sibEnd)), iszero(eq(activeLen, 1))) { leave }
                if or(iszero(eq(mload(0x3800), 0)), iszero(eq(mload(0x4200), root))) { leave }
                nextPtr := sibEnd
                good := 1
            }

            // Shared Stage 1..2 finish for k=3 (4 elements in 0x240..0x2a0 -> 2 -> 1 -> * INV_8)
            function finishCoset3Stages12(invX) -> foldedVal {
                let f0 := foldButterfly5(mload(0x240), mload(0x260), invX, 0x64a0)
                let iz1 := and(shr(32, INV_ZETA8_BITREV_LUT), MASK32)
                let f1 := foldButterfly5(mload(0x280), mload(0x2a0), mulmod(invX, iz1, P), 0x64a0)
                invX := mulmod(invX, invX, P)
                foldedVal := fp5Scale(foldButterfly5(f0, f1, invX, 0x6540), INV_8)
            }

            // Round-0 single-word (32 B = 8 uint32s) base-field F_p coset fold!
            function foldCoset3Round0Fp(w, qIdx) -> foldedVal, nextPt {
                // Validate ALL 8 base-field limbs in 5 opcodes!
                if or(and(w, SIGN8), and(add(w, BIAS8), SIGN8)) { fail(0x8288000d) }
                let invX := lookupRadix16(0x6700, qIdx, 5)
                nextPt := lookupRadix16(0x7100, qIdx, 5)
                let a0W0 := mload(0x8b00)
                let a0W1 := mload(0x8b20)
                for { let j := 0 } lt(j, 4) { j := add(j, 1) } {
                    let shV := sub(192, shl(6, j))
                    let u := and(shr(add(shV, 32), w), MASK32)
                    let v := and(shr(shV, w), MASK32)
                    let iz := and(shr(shl(5, j), INV_ZETA8_BITREV_LUT), MASK32)
                    mstore(add(0x240, shl(5, j)), foldStage0Fp(u, v, mulmod(invX, iz, P), a0W0, a0W1))
                }
                foldedVal := finishCoset3Stages12(mulmod(invX, invX, P))
            }

            // Rounds 1, 2, 3 F_{p^5} coset fold (160B at 0x100)
            function foldCoset3Fp5(qIdx, numChunks) -> foldedVal, nextPt {
                let invX := lookupRadix16(0x6700, qIdx, numChunks)
                nextPt := lookupRadix16(0x7100, qIdx, numChunks)
                for { let j := 0 } lt(j, 4) { j := add(j, 1) } {
                    let off := add(0x100, mul(j, 40))
                    let u := shr(96, mload(off))
                    if or(and(u, SIGN5), and(add(u, BIAS5), SIGN5)) { fail(0x8288000d) }
                    let v := shr(96, mload(add(off, 20)))
                    if or(and(v, SIGN5), and(add(v, BIAS5), SIGN5)) { fail(0x8288000d) }
                    let iz := and(shr(shl(5, j), INV_ZETA8_BITREV_LUT), MASK32)
                    mstore(add(0x240, shl(5, j)), foldButterfly5(u, v, mulmod(invX, iz, P), 0x6400))
                }
                foldedVal := finishCoset3Stages12(mulmod(invX, invX, P))
            }

            function evalPowKernel(alphaStartMem, count, z) -> acc {
                acc := 1
                let zPow := z
                for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                    let a := mload(add(alphaStartMem, shl(5, i)))
                    let factor := fp5Add(1, fp5Mul(a, fp5Sub(zPow, 1)))
                    switch i
                    case 0 { acc := factor }
                    default { acc := fp5Mul(acc, factor) }
                    if lt(add(i, 1), count) {
                        zPow := fp5Mul(zPow, zPow)
                    }
                }
            }

            // Direct unpacked 5-MUL pinwheel inside evalPowKernelBaseOpt
            function evalPowKernelBaseOpt(alpha2WStartMem, count, zBase) -> acc {
                let zPow := zBase
                let a01 := 0
                let a2 := 0
                let a34 := 0
                let endPtr := add(alpha2WStartMem, shl(6, count))
                for { let pOff := alpha2WStartMem } lt(pOff, endPtr) { pOff := add(pOff, 64) } {
                    let zMinus1 := addmod(zPow, sub(P, 1), P)
                    let t012 := mul(mload(pOff), zMinus1)
                    let t34 := mul(mload(add(pOff, 32)), zMinus1)
                    let f0 := mod(add(and(t012, MASK85), 1), P)
                    let f1 := mod(and(shr(85, t012), MASK85), P)
                    let f2 := mod(shr(170, t012), P)
                    let f3 := mod(and(t34, MASK128), P)
                    let f4 := mod(shr(128, t34), P)
                    switch eq(pOff, alpha2WStartMem)
                    case 1 {
                        a01 := or(f0, shl(64, f1))
                        a2 := f2
                        a34 := or(f3, shl(64, f4))
                    }
                    default {
                        let b01 := or(f0, shl(64, f1))
                        let b34 := or(f3, shl(64, f4))
                        let p0 := mul(a01, or(b01, shl(128, f2)))
                        let p1 := mul(or(a01, shl(128, a2)), b34)
                        let p2 := mul(a34, or(f2, shl(64, b34)))
                        let p3 := mul(or(a2, shl(64, a34)), b01)
                        let m22 := mul(a2, f2)
                        let wLo := add(add(p0, shl(128, p3)), shl(192, p1))
                        let wHi := add(add(p2, shr(128, p1)), shr(192, p3))
                        let c4 := add(add(and(shr(64, p1), MASK64), and(shr(128, p3), MASK64)), m22)
                        let c5 := and(wHi, MASK64)
                        let c6 := and(shr(64, wHi), MASK64)
                        let c7 := and(shr(128, wHi), MASK64)
                        let c8 := shr(192, wHi)
                        let r0 := mod(sub(add(add(OFF5, and(wLo, MASK64)), c5), c8), P)
                        let r1 := mod(add(and(shr(64, wLo), MASK64), c6), P)
                        a2 := mod(add(sub(add(OFF5, and(shr(128, wLo), MASK64)), c5), add(c7, c8)), P)
                        let r3 := mod(add(sub(add(OFF5, shr(192, wLo)), c6), c8), P)
                        let r4 := mod(sub(add(OFF5, c4), c7), P)
                        a01 := or(r0, shl(64, r1))
                        a34 := or(r3, shl(64, r4))
                    }
                    zPow := mulmod(zPow, zPow, P)
                }
                acc := or(
                    and(a01, MASK32),
                    or(shl(32, shr(64, a01)),
                    or(shl(64, a2),
                    or(shl(96, and(a34, MASK32)), shl(128, shr(64, a34)))))
                )
            }

            function evalFinalPoly2W8(zBase) -> acc {
                let z2 := mulmod(zBase, zBase, P)
                let z3 := mulmod(z2, zBase, P)
                let z4 := mulmod(z2, z2, P)
                let z5 := mulmod(z4, zBase, P)
                let z6 := mulmod(z4, z2, P)
                let z7 := mulmod(z6, zBase, P)
                let z8 := mulmod(z4, z4, P)
                let w0 := 0
                let w1 := 0
                for { let ptr := add(0x7b00, 3584) } iszero(lt(ptr, 0x7b00)) { ptr := sub(ptr, 512) } {
                    let s0 := add(
                        add(add(mul(w0, z8), mul(mload(add(ptr, 448)), z7)), add(mul(mload(add(ptr, 384)), z6), mul(mload(add(ptr, 320)), z5))),
                        add(add(mul(mload(add(ptr, 256)), z4), mul(mload(add(ptr, 192)), z3)), add(mul(mload(add(ptr, 128)), z2), add(mul(mload(add(ptr, 64)), zBase), mload(ptr))))
                    )
                    let s1 := add(
                        add(add(mul(w1, z8), mul(mload(add(ptr, 480)), z7)), add(mul(mload(add(ptr, 416)), z6), mul(mload(add(ptr, 352)), z5))),
                        add(add(mul(mload(add(ptr, 288)), z4), mul(mload(add(ptr, 224)), z3)), add(mul(mload(add(ptr, 160)), z2), add(mul(mload(add(ptr, 96)), zBase), mload(add(ptr, 32)))))
                    )
                    w0 := or(mod(and(s0, MASK85), P), or(shl(85, mod(and(shr(85, s0), MASK85), P)), shl(170, mod(shr(170, s0), P))))
                    w1 := or(mod(and(s1, MASK128), P), shl(128, mod(shr(128, s1), P)))
                }
                acc := or(
                    and(w0, MASK85),
                    or(shl(32, and(shr(85, w0), MASK85)),
                    or(shl(64, shr(170, w0)),
                    or(shl(96, and(w1, MASK128)), shl(128, shr(128, w1)))))
                )
            }

            function fail(code) {
                mstore(0x00, shl(224, code))
                revert(0x00, 4)
            }

            // ====== Profile Setup (mu0=18, k=3, 4 rounds, finalVars=6, powBits=24, logDomains=[23,22,20,18]) ======
            switch profileId
            case 1 {
                // MCA-128-V4 (128.173 bits)
                mstore(0xaa0, 22)
                mstore(0xac0, 16)
                mstore(0xae0, 14)
                mstore(0xb00, 13)
            }
            default {
                // Johnson-128-V4 (128.169 bits)
                mstore(0xaa0, 44)
                mstore(0xac0, 32)
                mstore(0xae0, 28)
                mstore(0xb00, 25)
            }

            // ====== Main Verification Entry ======
            let cdPtr := whirProof.offset
            mstore(0x7e0, add(cdPtr, whirProof.length))

            // 1. Public boundaries yPub0, yPub1 in F_p
            mstore(0x80, 0x383238382d707562300000000000000000000000000000000000000000000000)
            mstore(add(0x80, 9), depsHash)
            mstore(add(0x80, 41), shl(224, claimCount))
            mstore(0x8c0, mod(keccak256(0x80, 45), P))
            mstore8(add(0x80, 8), 0x31)
            mstore(0x8e0, mod(keccak256(0x80, 45), P))

            // 2. Init Transcript ("leanPCS-WHIR-KoalaBear5-v4" || uint8(profileId) || depsHash || uint32BE(claimCount))
            mstore(0x80, 0x6c65616e5043532d574849522d4b6f616c6142656172352d7634000000000000)
            mstore8(add(0x80, 26), profileId)
            mstore(add(0x80, 27), depsHash)
            mstore(add(0x80, 59), shl(224, claimCount))
            {
                let st := keccak256(0x80, 63)
                // 3. Read root_0 + OOD_0
                if gt(add(cdPtr, 32), mload(0x7e0)) { fail(0x82880001) }
                let root0 := calldataload(cdPtr)
                cdPtr := add(cdPtr, 32)
                mstore(0x820, root0)
                mstore(0x9060, root0)
                mstore(0x00, st)
                mstore(0x20, root0)
                st := keccak256(0x00, 64)
                // gPub is drawn after root0 is absorbed (commit first, then the public batching challenge).
                let gPub
                gPub, st := squeezeFp5(st)
                mstore(0x7c0, gPub)
                let zOod0
                zOod0, st := squeezeFp5(st)
                mstore(0x6c0, zOod0)
                let yOod0, p1, g0 := readFp5(cdPtr, mload(0x7e0))
                if iszero(g0) { fail(0x82880002) }
                cdPtr := p1
                mstore(0x00, st)
                mstore(0x20, shl(96, yOod0))
                st := keccak256(0x00, 52)
                // gamma0 is drawn after yOod0 is absorbed: the batching challenge must not be known
                // when the out-of-domain answer is chosen.
                let gamma0
                gamma0, st := squeezeFp5(st)
                mstore(0x740, gamma0)
                mstore(0x860, st)
                let clm := fp5Add(
                    fp5Add(mload(0x8c0), fp5Scale(gPub, mload(0x8e0))),
                    fp5Mul(gamma0, yOod0)
                )
                mstore(0x840, clm)
            }

            // 4. Four folding rounds (r = 0, 1, 2, 3), k = 3 each
            for { let r := 0 } lt(r, 4) { r := add(r, 1) } {
                let alphaBase := add(0x440, mul(r, 96))
                for { let s := 0 } lt(s, 3) { s := add(s, 1) } {
                    let cdEnd := mload(0x7e0)
                    let c0, pc0, ok0 := readFp5(cdPtr, cdEnd)
                    if iszero(ok0) { fail(0x82880003) }
                    let c1, pc1, ok1 := readFp5(pc0, cdEnd)
                    if iszero(ok1) { fail(0x82880004) }
                    let c2, pc2, ok2 := readFp5(pc1, cdEnd)
                    if iszero(ok2) { fail(0x82880005) }
                    cdPtr := pc2
                    let lhs := fp5Add(fp5Add(c0, c0), fp5Add(c1, c2))
                    if iszero(eq(lhs, mload(0x840))) { fail(0x82880006) }
                    let st := mload(0x860)
                    mstore(0x80, st)
                    mstore(add(0x80, 32), shl(96, c0))
                    mstore(add(0x80, 52), shl(96, c1))
                    mstore(add(0x80, 72), shl(96, c2))
                    st := keccak256(0x80, 92)
                    let alpha
                    alpha, st := squeezeFp5(st)
                    mstore(0x860, st)
                    mstore(add(alphaBase, shl(5, s)), alpha)
                    let a01 := or(and(alpha, MASK32), shl(64, and(shr(32, alpha), MASK32)))
                    let a2 := and(shr(64, alpha), MASK32)
                    let a34 := or(and(shr(96, alpha), MASK32), shl(64, shr(128, alpha)))
                    let pOff := add(0x6400, mul(s, 0xa0))
                    mstore(pOff, a01)
                    mstore(add(pOff, 0x20), or(a01, shl(128, a2)))
                    mstore(add(pOff, 0x40), a34)
                    mstore(add(pOff, 0x60), or(a2, shl(64, a34)))
                    mstore(add(pOff, 0x80), a2)
                    let aIdx := add(mul(r, 3), s)
                    let wOff := add(0x8b00, shl(6, aIdx))
                    mstore(wOff, or(and(alpha, MASK32), or(shl(85, and(shr(32, alpha), MASK32)), shl(170, a2))))
                    mstore(add(wOff, 32), or(and(shr(96, alpha), MASK32), shl(128, shr(128, alpha))))
                    mstore(0x840, fp5Add(c0, fp5Mul(alpha, fp5Add(c1, fp5Mul(alpha, c2)))))
                }

                if lt(r, 3) {
                    let cdEnd := mload(0x7e0)
                    if gt(add(cdPtr, 32), cdEnd) { fail(0x82880007) }
                    let nxtRoot := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 32)
                    mstore(0x8a0, nxtRoot)
                    let st := mload(0x860)
                    mstore(0x00, st)
                    mstore(0x20, nxtRoot)
                    st := keccak256(0x00, 64)
                    let zOodNext
                    zOodNext, st := squeezeFp5(st)
                    mstore(add(0x6c0, shl(5, add(r, 1))), zOodNext)
                    let yOodNext, pn, okn := readFp5(cdPtr, cdEnd)
                    if iszero(okn) { fail(0x82880008) }
                    cdPtr := pn
                    mstore(0x880, yOodNext)
                    mstore(0x00, st)
                    mstore(0x20, shl(96, yOodNext))
                    mstore(0x860, keccak256(0x00, 52))
                }

                if eq(r, 3) {
                    let cdEnd := mload(0x7e0)
                    if gt(add(cdPtr, 1280), cdEnd) { fail(0x82880009) }
                    mstore(0x5e00, mload(0x860))
                    calldatacopy(0x5e20, cdPtr, 1280)
                    mstore(0x860, keccak256(0x5e00, 1312))
                    for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                        let w := shr(96, mload(add(0x5e20, mul(i, 20))))
                        if or(and(w, SIGN5), and(add(w, BIAS5), SIGN5)) { fail(0x82880009) }
                        mstore(add(0x5600, shl(5, i)), w)
                        let p2 := add(0x7b00, shl(6, i))
                        mstore(p2, or(and(w, MASK32), or(shl(85, and(shr(32, w), MASK32)), shl(170, and(shr(64, w), MASK32)))))
                        mstore(add(p2, 32), or(and(shr(96, w), MASK32), shl(128, shr(128, w))))
                    }
                    cdPtr := add(cdPtr, 1280)
                }

                // PoW check (24 bits => top 24 bits zero => shr(232, st) == 0)
                {
                    if gt(add(cdPtr, 8), mload(0x7e0)) { fail(0x8288000a) }
                    let powWord := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 8)
                    mstore(0x00, mload(0x860))
                    mstore(0x20, powWord)
                    let st := keccak256(0x00, 40)
                    if shr(232, st) { fail(0x8288000b) }
                    mstore(0x860, st)
                }

                let numQ := mload(add(0xaa0, shl(5, r)))
                let omegaInv := OMEGA_INV_23
                let omega8 := OMEGA_8_23
                let depth := 20
                let numChunks := 5
                switch r
                case 1 {
                    omegaInv := OMEGA_INV_22
                    omega8 := OMEGA_8_22
                    depth := 19
                    numChunks := 5
                }
                case 2 {
                    omegaInv := OMEGA_INV_20
                    omega8 := OMEGA_8_20
                    depth := 17
                    numChunks := 5
                }
                case 3 {
                    omegaInv := OMEGA_INV_18
                    omega8 := OMEGA_8_18
                    depth := 15
                    numChunks := 4
                }

                let ptDst := add(0x1800, shl(11, r))
                let cosetMask := sub(shl(depth, 1), 1)
                buildRadix16Tables(omegaInv, depth, 0x6700)
                buildRadix16Tables(omega8, depth, 0x7100)
                mstore(0x860, squeezeIndicesSorted(mload(0x860), numQ, cosetMask))

                // Read leaves, hash leaves, fold cosets (r=0: 32B single-word F_p; r=1..3: 160B F_{p^5})
                switch r
                case 0 {
                    for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                        let qOff := shl(5, q)
                        let qIdx := mload(add(0x1000, qOff))
                        if gt(add(cdPtr, 32), mload(0x7e0)) { fail(0x8288000c) }
                        let w := calldataload(cdPtr)
                        cdPtr := add(cdPtr, 32)
                        mstore(0x00, w)
                        let leafHash := keccak256(0x00, 32)
                        mstore(add(0x3800, qOff), qIdx)
                        mstore(add(0x4200, qOff), leafHash)
                        let fv, npt := foldCoset3Round0Fp(w, qIdx)
                        mstore(add(0x4c00, qOff), fv)
                        mstore(add(ptDst, qOff), npt)
                    }
                }
                default {
                    for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                        let qOff := shl(5, q)
                        let qIdx := mload(add(0x1000, qOff))
                        if gt(add(cdPtr, 160), mload(0x7e0)) { fail(0x8288000c) }
                        calldatacopy(0x100, cdPtr, 160)
                        let leafHash := keccak256(0x100, 160)
                        mstore(add(0x3800, qOff), qIdx)
                        mstore(add(0x4200, qOff), leafHash)
                        cdPtr := add(cdPtr, 160)
                        let fv, npt := foldCoset3Fp5(qIdx, numChunks)
                        mstore(add(0x4c00, qOff), fv)
                        mstore(add(ptDst, qOff), npt)
                    }
                }

                let pNext, okMp := verifyMultiproofSorted(mload(0x820), depth, numQ, cdPtr, mload(0x7e0))
                if iszero(okMp) { fail(0x8288000e) }
                cdPtr := pNext

                if lt(r, 3) {
                    let gammaNext
                    let st := mload(0x860)
                    gammaNext, st := squeezeFp5(st)
                    mstore(0x860, st)
                    mstore(add(0x740, shl(5, add(r, 1))), gammaNext)
                    let clm := fp5Add(mload(0x840), fp5Mul(gammaNext, mload(0x880)))
                    let gPow := fp5Mul(gammaNext, gammaNext)
                    for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                        clm := fp5Add(clm, fp5Mul(gPow, mload(add(0x4c00, shl(5, q)))))
                        gPow := fp5Mul(gPow, gammaNext)
                    }
                    mstore(0x840, clm)
                    mstore(0x820, mload(0x8a0))
                }

                if eq(r, 3) {
                    for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                        let expected := evalFinalPoly2W8(mload(add(0x3000, shl(5, q))))
                        if iszero(eq(mload(add(0x4c00, shl(5, q))), expected)) { fail(0x8288000f) }
                    }
                }
            }

            // 5. Final 6 sumcheck steps
            {
                let alphaFinalBase := add(0x440, 384)
                for { let s := 0 } lt(s, 6) { s := add(s, 1) } {
                    let cdEnd := mload(0x7e0)
                    let c0, pc0, ok0 := readFp5(cdPtr, cdEnd)
                    if iszero(ok0) { fail(0x82880011) }
                    let c1, pc1, ok1 := readFp5(pc0, cdEnd)
                    if iszero(ok1) { fail(0x82880012) }
                    let c2, pc2, ok2 := readFp5(pc1, cdEnd)
                    if iszero(ok2) { fail(0x82880013) }
                    cdPtr := pc2
                    let lhs := fp5Add(fp5Add(c0, c0), fp5Add(c1, c2))
                    if iszero(eq(lhs, mload(0x840))) { fail(0x82880014) }
                    let st := mload(0x860)
                    mstore(0x80, st)
                    mstore(add(0x80, 32), shl(96, c0))
                    mstore(add(0x80, 52), shl(96, c1))
                    mstore(add(0x80, 72), shl(96, c2))
                    st := keccak256(0x80, 92)
                    let alpha
                    alpha, st := squeezeFp5(st)
                    mstore(0x860, st)
                    mstore(add(alphaFinalBase, shl(5, s)), alpha)
                    let wOff := add(0x8b00, shl(6, add(12, s)))
                    mstore(wOff, or(and(alpha, MASK32), or(shl(85, and(shr(32, alpha), MASK32)), shl(170, and(shr(64, alpha), MASK32)))))
                    mstore(add(wOff, 32), or(and(shr(96, alpha), MASK32), shl(128, shr(128, alpha))))
                    mstore(0x840, fp5Add(c0, fp5Mul(alpha, fp5Add(c1, fp5Mul(alpha, c2)))))
                }

                // Fold finalCoeffs in-place at alpha[12..17]
                let half := 64
                for { let s := 0 } lt(s, 6) { s := add(s, 1) } {
                    half := shr(1, half)
                    let a := mload(add(alphaFinalBase, shl(5, s)))
                    let a01 := or(and(a, MASK32), shl(64, and(shr(32, a), MASK32)))
                    let a2 := and(shr(64, a), MASK32)
                    let a34 := or(and(shr(96, a), MASK32), shl(64, shr(128, a)))
                    mstore(0x6400, a01)
                    mstore(0x6420, or(a01, shl(128, a2)))
                    mstore(0x6440, a34)
                    mstore(0x6460, or(a2, shl(64, a34)))
                    mstore(0x6480, a2)
                    for { let m := 0 } lt(m, half) { m := add(m, 1) } {
                        let f0 := mload(add(0x5600, shl(6, m)))
                        let f1 := mload(add(0x5600, add(shl(6, m), 32)))
                        let diff := fp5Sub(f1, f0)
                        let prod := fp5MulPinwheelFromMem(
                            0x6400,
                            and(diff, MASK32),
                            and(shr(32, diff), MASK32),
                            and(shr(64, diff), MASK32),
                            and(shr(96, diff), MASK32),
                            shr(128, diff)
                        )
                        mstore(add(0x5600, shl(5, m)), fp5Add(f0, prod))
                    }
                }
            }

            mstore(0x800, mload(0x5600))
            if iszero(eq(cdPtr, mload(0x7e0))) { fail(0x82880010) }

            // 6. Final W_total(allAlphas)
            let wTotal := fp5Add(1, fp5Mul(mload(0x440), fp5Sub(mload(0x7c0), 1)))
            for { let i := 1 } lt(i, 18) { i := add(i, 1) } {
                wTotal := fp5Mul(wTotal, fp5Sub(1, mload(add(0x440, shl(5, i)))))
            }

            // OOD0 (all 18 alphas)
            wTotal := fp5Add(wTotal, fp5Mul(mload(0x740), evalPowKernel(0x440, 18, mload(0x6c0))))

            // Round 0->1 OOD1 + q0 shifts (15 alphas starting at index 3 -> 0x4a0 / 0x8bc0)
            {
                let q0 := mload(0xaa0)
                let g1 := mload(0x760)
                wTotal := fp5Add(wTotal, fp5Mul(g1, evalPowKernel(0x4a0, 15, mload(0x6e0))))
                let gp1 := fp5Mul(g1, g1)
                for { let q := 0 } lt(q, q0) { q := add(q, 1) } {
                    wTotal := fp5Add(wTotal, fp5Mul(gp1, evalPowKernelBaseOpt(0x8bc0, 15, mload(add(0x1800, shl(5, q))))))
                    gp1 := fp5Mul(gp1, g1)
                }
            }

            // Round 1->2 OOD2 + q1 shifts (12 alphas starting at index 6 -> 0x500 / 0x8c80)
            {
                let q1 := mload(0xac0)
                let g2 := mload(0x780)
                wTotal := fp5Add(wTotal, fp5Mul(g2, evalPowKernel(0x500, 12, mload(0x700))))
                let gp2 := fp5Mul(g2, g2)
                for { let q := 0 } lt(q, q1) { q := add(q, 1) } {
                    wTotal := fp5Add(wTotal, fp5Mul(gp2, evalPowKernelBaseOpt(0x8c80, 12, mload(add(0x2000, shl(5, q))))))
                    gp2 := fp5Mul(gp2, g2)
                }
            }

            // Round 2->3 OOD3 + q2 shifts (9 alphas starting at index 9 -> 0x560 / 0x8d40)
            {
                let q2 := mload(0xae0)
                let g3 := mload(0x7a0)
                wTotal := fp5Add(wTotal, fp5Mul(g3, evalPowKernel(0x560, 9, mload(0x720))))
                let gp3 := fp5Mul(g3, g3)
                for { let q := 0 } lt(q, q2) { q := add(q, 1) } {
                    wTotal := fp5Add(wTotal, fp5Mul(gp3, evalPowKernelBaseOpt(0x8d40, 9, mload(add(0x2800, shl(5, q))))))
                    gp3 := fp5Mul(gp3, g3)
                }
            }

            ok := eq(mload(0x840), fp5Mul(mload(0x800), wTotal))
        }
    }
}
