// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title LeanPcs8288VerifierV7
/// @notice V7 gas-reduction successor of LeanPcs8288VerifierV6. Baseline commit: a byte-identical copy of V6 logic (accepts artifacts/vectors-v4.json).
/// @dev Targets Challenge II-B (MCA-128 Rung 2 <= 3.0M) and II-C (Johnson-128 Rung 1 <= 6.0M; Rung 2 <= 3.0M is not met):
/// 1. Block-3 precomputed W_total kernel (evalPowKernelBlock3): partitions allAlphas[3..17] into 5 shared
/// 3-variable blocks (6 Fp5 muls/block once -> degree-7 2W8 base-field dot products), cutting W_total
/// Fp5 multiplications from 1,296 to 396 on Johnson-128 (-69% Fp5 muls, ~460k gas saved).
/// 2. 2W-native (85-bit + 128-bit) foldButterfly5_2W across all k=3 stages: cuts 5 MULs -> 2 MULs per
/// butterfly and eliminates all intermediate 32-bit SWAR packing/unpacking.
/// 3. Zero per-query INV_8 scaling: folds INV_8 once into gammaNext^2 (r=0,1,2) and 8x into finalCoeffs2W (r=3).
/// 4. Unrolled k=3 Stage 0..2 with compile-time INV_ZETA8 constants (eliminating j=0 mulmod(_,1,P) and 0x240 spills).
/// 5. Interleaved 64B pointer-strided verifyMultiproofSorted + register-only top-of-tree single-path loop.
contract LeanPcs8288VerifierV7 {
    uint256 internal constant SLOT_DEPS_HASH = 0x8288;
    uint256 internal constant SLOT_CLAIM_COUNT = 0x8289;
    uint256 internal constant SLOT_PROFILE_ID = 0x828a;
    uint256 internal constant SLOT_ROOT0 = 0x828b;

    uint8 public constant PROFILE_MCA_128 = 1;
    uint8 public constant PROFILE_JOHNSON_128 = 2;

    uint256 internal constant P = 2130706433; // 2^31 - 2^24 + 1 = 0x7f000001
    uint256 internal constant TWO_P = 4261412866;
    uint256 internal constant FOUR_P = 8522825732;
    uint256 internal constant P5 = 0x0000000000000000000000007f0000017f0000017f0000017f0000017f000001;
    uint256 internal constant BIAS5 = 0x00000000000000000000000000ffffff00ffffff00ffffff00ffffff00ffffff;
    uint256 internal constant SIGN5 = 0x0000000000000000000000008000000080000000800000008000000080000000;
    uint256 internal constant BIAS8 = 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff;
    uint256 internal constant SIGN8 = 0x8000000080000000800000008000000080000000800000008000000080000000;
    uint256 internal constant P_W0 = 0x00000000000001fc0000040000000000000fe00000200000000000007f000001;
    uint256 internal constant P_W1 = 0x0000000000000000000000007f0000010000000000000000000000007f000001;
    uint256 internal constant TWO_P_W0 = 0x00000000000003f80000080000000000001fc0000040000000000000fe000002;
    uint256 internal constant TWO_P_W1 = 0x000000000000000000000000fe000002000000000000000000000000fe000002;
    uint256 internal constant OFF5 = 22699549518137917445; // 5 * P * P
    uint256 internal constant MASK32 = 0xffffffff;
    uint256 internal constant MASK64 = 0xffffffffffffffff;
    uint256 internal constant MASK85 = 0x1fffffffffffffffffffff;
    uint256 internal constant MASK128 = 0xffffffffffffffffffffffffffffffff;
    uint256 internal constant BITREV4_LUT = 0xf7b3d591e6a2c480;

    // V4/V5 domain roots: logDomains = [23, 22, 20, 18] -> depths [20, 19, 17, 15]
    uint256 internal constant OMEGA_INV_23 = 1761238261;
    uint256 internal constant OMEGA_INV_22 = 1149154590;
    uint256 internal constant OMEGA_INV_20 = 1640213611;
    uint256 internal constant OMEGA_INV_18 = 2085064165;
    uint256 internal constant OMEGA_8_23 = 1364057261;
    uint256 internal constant OMEGA_8_22 = 339671193;
    uint256 internal constant OMEGA_8_20 = 373019801;
    uint256 internal constant OMEGA_8_18 = 1168510561;
    uint256 internal constant INV_8 = 1864368129;
    uint256 internal constant INV_ZETA8_1 = 0x00feffff;
    uint256 internal constant INV_ZETA8_2 = 0x67b1c9b1;
    uint256 internal constant INV_ZETA8_3 = 0x16cd01b7;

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
        (bool ok, bytes32 root0) = _verifyWhirV7Calldata(depsHash, claimCount, profileId, whirProof);
        if (!ok) revert InvalidWhirProof();
        assembly {
            tstore(SLOT_DEPS_HASH, depsHash)
            tstore(SLOT_CLAIM_COUNT, claimCount)
            tstore(SLOT_PROFILE_ID, profileId)
            tstore(SLOT_ROOT0, root0)
        }
        emit BatchVerified(depsHash, claimCount, profileId);
        return true;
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

    function _verifyWhirV7Calldata(
        bytes32 depsHash,
        uint32 claimCount,
        uint8 profileId,
        bytes calldata whirProof
    ) internal pure returns (bool ok, bytes32 root0Out) {
        assembly {
            // Fixed disjoint memory map:
            // 0x00..0x3f : Keccak scratchpad
            // 0x80..0xff : transcript/header scratch
            // 0x100..0x19f : raw coset leaf buffer (160B in r=1,2,3)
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
            // 0x3800..0x47ff : interleaved active[0..63] (64B each: idx @ +0, hash @ +32)
            // 0x4c00..0x53ff : foldedVals_x8[0..63] (scaled by 8; INV_8 folded out!)
            // 0x5600..0x5dff : finalCoeffs[0..63] (unscaled)
            // 0x5e00..0x63ff : finalCoeffs absorb scratch (1312B)
            // 0x6400..0x65df : roundAlphasPinwheel[0..2] (each 5 words = 0xa0B)
            // 0x6700..0x70ff : invTables (up to 5 chunks * 16 words)
            // 0x7100..0x7aff : ptTables (up to 5 chunks * 16 words)
            // 0x7b00..0x8aff : finalCoeffs2W_x8[0..63] (each 2 words, scaled by 8 mod P!)
            // 0x8b00..0x8b3f : alpha0_2W (only needed for Round-0 foldStage0Fp)
            // 0x9000..0x99ff : block3Tables[0..4] (5 blocks * 8 coeffs * 64B = 0xa00B)

            function fpPow2Exp(base, logExp) -> res {
                res := base
                for { let i := 0 } lt(i, logExp) { i := add(i, 1) } {
                    res := mulmod(res, res, P)
                }
            }

            function buildRadix16Tables(base, depth, tableMem) {
                let numChunks := shr(2, add(depth, 3))
                let step := base
                for { let c := numChunks } gt(c, 0) {} {
                    c := sub(c, 1)
                    let rem := sub(depth, shl(2, c))
                    let width := 4
                    if lt(rem, 4) { width := rem }
                    let sz := shl(width, 1)
                    let chunkPtr := add(tableMem, shl(9, c))
                    let cur := 1
                    switch width
                    case 4 {
                        mstore(add(chunkPtr, 0), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 256), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 128), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 384), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 64), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 320), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 192), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 448), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 32), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 288), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 160), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 416), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 96), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 352), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 224), cur)
                        cur := mulmod(cur, step, P)
                        mstore(add(chunkPtr, 480), cur)
                    }
                    default {
                        let wShift := sub(4, width)
                        for { let k := 0 } lt(k, sz) { k := add(k, 1) } {
                            let revK := shr(wShift, and(shr(shl(2, k), BITREV4_LUT), 0xf))
                            mstore(add(chunkPtr, shl(5, revK)), cur)
                            cur := mulmod(cur, step, P)
                        }
                    }
                    if gt(c, 0) { step := fpPow2Exp(step, width) }
                }
            }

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

            // Store packed SWAR Fp5 element into 2W (85-bit + 128-bit) slot at dst
            function store2W(dst, w) {
                mstore(dst, or(and(w, MASK32), or(shl(85, and(shr(32, w), MASK32)), shl(170, and(shr(64, w), MASK32)))))
                mstore(add(dst, 32), or(and(shr(96, w), MASK32), shl(128, shr(128, w))))
            }

            // Build 8-coeff 2W table for (1+a0*(z-1))*(1+a1*(z^2-1))*(1+a2*(z^4-1)) in 4 Fp5 muls.
            function buildBlock3Table(a0, a1, a2, dst) {
                let d0 := fp5Sub(1, a0)
                let e11 := fp5Mul(a0, a1)
                let e10 := fp5Sub(a1, e11)
                let e00 := fp5Sub(d0, e10)
                let e01 := fp5Sub(a0, e11)
                let c4 := fp5Mul(e00, a2)
                store2W(dst, fp5Sub(e00, c4))
                store2W(add(dst, 256), c4)
                let c5 := fp5Mul(e01, a2)
                store2W(add(dst, 64), fp5Sub(e01, c5))
                store2W(add(dst, 320), c5)
                let c7 := fp5Mul(e11, a2)
                // e00+e01+e10+e11=1, so c4+c5+c6+c7=a2.
                let c6 := fp5Sub(a2, fp5Add(fp5Add(c4, c5), c7))
                store2W(add(dst, 128), fp5Sub(e10, c6))
                store2W(add(dst, 384), c6)
                store2W(add(dst, 192), fp5Sub(e11, c7))
                store2W(add(dst, 448), c7)
            }

            // Evaluate product of numBlocks consecutive Block-3 tables starting at tableStartMem!
            function k7EvalBlock(ptr, z) -> f0, f1, f2, f3, f4, zNext {
                    let z2 := mulmod(z, z, P)
                    let z3 := mulmod(z2, z, P)
                    let z4 := mulmod(z2, z2, P)
                    let z5 := mulmod(z4, z, P)
                    let z6 := mulmod(z4, z2, P)
                    let z7 := mulmod(z6, z, P)
                    let s0 := add(
                        add(add(mul(mload(add(ptr, 448)), z7), mul(mload(add(ptr, 384)), z6)), add(mul(mload(add(ptr, 320)), z5), mul(mload(add(ptr, 256)), z4))),
                        add(add(mul(mload(add(ptr, 192)), z3), mul(mload(add(ptr, 128)), z2)), add(mul(mload(add(ptr, 64)), z), mload(ptr)))
                    )
                    let s1 := add(
                        add(add(mul(mload(add(ptr, 480)), z7), mul(mload(add(ptr, 416)), z6)), add(mul(mload(add(ptr, 352)), z5), mul(mload(add(ptr, 288)), z4))),
                        add(add(mul(mload(add(ptr, 224)), z3), mul(mload(add(ptr, 160)), z2)), add(mul(mload(add(ptr, 96)), z), mload(add(ptr, 32))))
                    )
                    f0 := mod(and(s0, MASK85), P)
                    f1 := mod(and(shr(85, s0), MASK85), P)
                    f2 := mod(shr(170, s0), P)
                    f3 := mod(and(s1, MASK128), P)
                    f4 := mod(shr(128, s1), P)
                    zNext := mulmod(z4, z4, P)
            }

            function evalPowKernelBlock3(tableStartMem, numBlocks, zBase) -> acc {
                let z := zBase
                let a01 := 0
                let a2 := 0
                let a34 := 0
                let endPtr := add(tableStartMem, shl(9, numBlocks))
                if iszero(numBlocks) { leave }
                for { let ptr := tableStartMem } 1 { } {
                    let b01, b2, b34
                    {
                        let z2 := mulmod(z, z, P)
                        let z3 := mulmod(z2, z, P)
                        let z4 := mulmod(z2, z2, P)
                        let z5 := mulmod(z4, z, P)
                        let z6 := mulmod(z4, z2, P)
                        let z7 := mulmod(z6, z, P)
                        let s0 := add(
                            add(add(mul(mload(add(ptr, 448)), z7), mul(mload(add(ptr, 384)), z6)), add(mul(mload(add(ptr, 320)), z5), mul(mload(add(ptr, 256)), z4))),
                            add(add(mul(mload(add(ptr, 192)), z3), mul(mload(add(ptr, 128)), z2)), add(mul(mload(add(ptr, 64)), z), mload(ptr)))
                        )
                        let s1 := add(
                            add(add(mul(mload(add(ptr, 480)), z7), mul(mload(add(ptr, 416)), z6)), add(mul(mload(add(ptr, 352)), z5), mul(mload(add(ptr, 288)), z4))),
                            add(add(mul(mload(add(ptr, 224)), z3), mul(mload(add(ptr, 160)), z2)), add(mul(mload(add(ptr, 96)), z), mload(add(ptr, 32))))
                        )
                        b01 := or(mod(and(s0, MASK85), P), shl(64, mod(and(shr(85, s0), MASK85), P)))
                        b2 := mod(shr(170, s0), P)
                        b34 := or(mod(and(s1, MASK128), P), shl(64, mod(shr(128, s1), P)))
                        z := z4
                    }
                    switch eq(ptr, tableStartMem)
                    case 1 { a01 := b01 a2 := b2 a34 := b34 }
                    default {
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
                        a2 := mod(add(sub(add(OFF5, and(shr(128, wLo), MASK64)), c5), add(c7, c8)), P)
                        let r3 := mod(add(sub(add(OFF5, shr(192, wLo)), c6), c8), P)
                        let r4 := mod(sub(add(OFF5, c4), c7), P)
                        a01 := or(r0, shl(64, r1))
                        a34 := or(r3, shl(64, r4))
                    }
                    ptr := add(ptr, 512)
                    if eq(ptr, endPtr) { break }
                    z := mulmod(z, z, P)
                }
                acc := or(
                    and(a01, MASK32),
                    or(shl(32, shr(64, a01)),
                    or(shl(64, a2),
                    or(shl(96, and(a34, MASK32)), shl(128, shr(64, a34)))))
                )
            }

            function f7Pack(a) -> w {
                w := or(and(a, MASK32), or(shl(51, and(shr(32, a), MASK32)), or(shl(102, and(shr(64, a), MASK32)), or(shl(153, and(shr(96, a), MASK32)), shl(204, shr(128, a))))))
            }
            function f7Prepare(a, ptr) {
                mstore(ptr, f7Pack(a))
                let a15 := or(mod(shl(15, and(a, MASK32)), P), or(shl(32, mod(shl(15, and(shr(32, a), MASK32)), P)), or(shl(64, mod(shl(15, and(shr(64, a), MASK32)), P)), or(shl(96, mod(shl(15, and(shr(96, a), MASK32)), P)), shl(128, mod(shl(15, shr(128, a)), P))))))
                mstore(add(ptr, 0x20), f7Pack(a15))
            }
            function f7Mul(ptr, t) -> m {
                let modulus := 0x800000000000000000000000000000000000003fffffffffffffffffffffffff
                m := addmod(addmod(mulmod(mload(ptr), and(t, 0x7fff000000000fffe000000001fffc000000003fff8000000007fff), modulus), mulmod(mload(add(ptr, 0x20)), and(shr(15, t), 0xffff000000001fffe000000003fffc000000007fff800000000ffff), modulus), modulus), 0x3000067060c1960000ce0c1832c00019c18306580003383060cb000067060c19, modulus)
            }
            // Stage-0 F_{p^5} butterfly from packed SWAR u, v -> returning 2W (r012, r34) directly!
            function foldButterfly5To2W(u, v, yInv, aPtr) -> r012, r34 {
                // Canonical inputs give independent 32-bit SWAR sums and differences.
                // yInv may be unreduced (<2^62); every product is <2^94 and fits a 128-bit lane.
                let sums := add(u, v)
                let diffs := sub(add(u, P5), v)
                let s01 := or(and(sums, MASK32), shl(128, and(shr(32, sums), MASK32)))
                let s2 := and(shr(64, sums), MASK32)
                let s34 := or(and(shr(96, sums), MASK32), shl(128, shr(128, sums)))
                let dy01 := sub(add(mul(or(and(diffs, MASK32), shl(128, and(shr(32, diffs), MASK32))), yInv), TWO_P_W1), s01)
                let dy2 := sub(add(mul(and(shr(64, diffs), MASK32), yInv), TWO_P), s2)
                let dy34 := sub(add(mul(or(and(shr(96, diffs), MASK32), shl(128, shr(128, diffs))), yInv), TWO_P_W1), s34)
                let t := or(mod(and(dy01, MASK128), P), or(shl(51, mod(shr(128, dy01), P)), or(shl(102, mod(dy2, P)), or(shl(153, mod(and(dy34, MASK128), P)), shl(204, mod(shr(128, dy34), P))))))
                let m := f7Mul(aPtr, t)
                let r0 := add(and(s01, MASK128), and(m, 0x7ffffffffffff))
                let r1 := add(shr(128, s01), and(shr(51, m), 0x7ffffffffffff))
                let r2 := add(s2, and(shr(102, m), 0x7ffffffffffff))
                let r3 := add(and(s34, MASK128), and(shr(153, m), 0x7ffffffffffff))
                let r4 := add(shr(128, s34), and(shr(204, m), 0x7ffffffffffff))
                // Lazy output limbs <= 2^51 - 1 + 2(P - 1); the next stage supplies larger P-multiple offsets.
                r012 := or(r0, or(shl(85, r1), shl(170, r2)))
                r34 := or(r3, shl(128, r4))
            }

            // 2W-native Stage-1 butterfly (2 MULs instead of 5 for t0..t4!), returning 2W (r012, r34)
            function foldButterfly2WTo2W(u012, u34, v012, v34, yInv, aPtr) -> r012, r34 {
                let s012 := add(u012, v012)
                let s34 := add(u34, v34)
                let dy012 := sub(add(mul(sub(add(u012, P_W0), v012), yInv), TWO_P_W0), s012)
                let dy34 := sub(add(mul(sub(add(u34, P_W1), v34), yInv), TWO_P_W1), s34)
                let t0 := mod(and(dy012, MASK85), P)
                let t1 := mod(and(shr(85, dy012), MASK85), P)
                let t2 := mod(shr(170, dy012), P)
                let t3 := mod(and(dy34, MASK128), P)
                let t4 := mod(shr(128, dy34), P)
                let t := or(t0, or(shl(51, t1), or(shl(102, t2), or(shl(153, t3), shl(204, t4)))))
                let m := f7Mul(aPtr, t)
                let r0 := mod(add(and(s012, MASK85), and(shr(0, m), 0x7ffffffffffff)), P)
                let r1 := mod(add(and(shr(85, s012), MASK85), and(shr(51, m), 0x7ffffffffffff)), P)
                let r2 := mod(add(shr(170, s012), and(shr(102, m), 0x7ffffffffffff)), P)
                let r3 := mod(add(and(s34, MASK128), and(shr(153, m), 0x7ffffffffffff)), P)
                let r4 := mod(add(shr(128, s34), and(shr(204, m), 0x7ffffffffffff)), P)
                r012 := or(r0, or(shl(85, r1), shl(170, r2)))
                r34 := or(r3, shl(128, r4))
            }

            // 2W-native Stage-2 final butterfly -> returns packed SWAR (8 * foldedVal; INV_8 folded out!)
            function foldButterfly2WToSwar(u012, u34, v012, v34, yInv, aPtr) -> r {
                let s012 := add(u012, v012)
                let s34 := add(u34, v34)
                let dy012 := sub(add(mul(sub(add(u012, P_W0), v012), yInv), TWO_P_W0), s012)
                let dy34 := sub(add(mul(sub(add(u34, P_W1), v34), yInv), TWO_P_W1), s34)
                let t0 := mod(and(dy012, MASK85), P)
                let t1 := mod(and(shr(85, dy012), MASK85), P)
                let t2 := mod(shr(170, dy012), P)
                let t3 := mod(and(dy34, MASK128), P)
                let t4 := mod(shr(128, dy34), P)
                let t := or(t0, or(shl(51, t1), or(shl(102, t2), or(shl(153, t3), shl(204, t4)))))
                let m := f7Mul(aPtr, t)
                let r0 := mod(add(and(s012, MASK85), and(shr(0, m), 0x7ffffffffffff)), P)
                let r1 := mod(add(and(shr(85, s012), MASK85), and(shr(51, m), 0x7ffffffffffff)), P)
                let r2 := mod(add(shr(170, s012), and(shr(102, m), 0x7ffffffffffff)), P)
                let r3 := mod(add(and(s34, MASK128), and(shr(153, m), 0x7ffffffffffff)), P)
                let r4 := mod(add(shr(128, s34), and(shr(204, m), 0x7ffffffffffff)), P)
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

            // Interleaved 64B pointer-strided multiproof verifier + register-only single-path fast loop!
            function verifyMultiproofSorted(root, depth, numQ, ptr, endPtr) -> nextPtr, good {
                if gt(add(ptr, 2), endPtr) { leave }
                let numSib := shr(240, calldataload(ptr))
                let sibPtr := add(ptr, 2)
                let sibEnd := add(sibPtr, shl(5, numSib))
                if gt(sibEnd, endPtr) { leave }
                let activeEnd := add(0x3800, shl(5, numQ))
                let d := 0
                for {} and(lt(d, depth), gt(activeEnd, 0x3820)) { d := add(d, 1) } {
                    mstore(activeEnd, not(0))
                    let outP := 0x3800
                    let p := 0x3800
                    for {} lt(p, activeEnd) {} {
                        let idx := mload(p)
                        let parent := shr(1, idx)
                        mstore(outP, parent)
                        switch eq(shr(1, mload(add(p, 32))), parent)
                        case 1 {
                            mstore(add(outP, 0x800), keccak256(add(p, 0x800), 0x40))
                            p := add(p, 64)
                        }
                        default {
                            let side := shl(5, and(idx, 1))
                            mstore(side, mload(add(p, 0x800)))
                            calldatacopy(xor(side, 32), sibPtr, 32)
                            sibPtr := add(sibPtr, 32)
                            mstore(add(outP, 0x800), keccak256(0x00, 0x40))
                            p := add(p, 32)
                        }
                        outP := add(outP, 32)
                    }
                    activeEnd := outP
                }
                let curIdx := mload(0x3800)
                let curH := mload(0x4000)
                for {} lt(d, depth) { d := add(d, 1) } {
                    let sib := calldataload(sibPtr)
                    sibPtr := add(sibPtr, 32)
                    switch and(curIdx, 1)
                    case 0 {
                        mstore(0x00, curH)
                        mstore(0x20, sib)
                    }
                    default {
                        mstore(0x00, sib)
                        mstore(0x20, curH)
                    }
                    curH := keccak256(0x00, 0x40)
                    curIdx := shr(1, curIdx)
                }
                if or(iszero(eq(sibPtr, sibEnd)), iszero(eq(activeEnd, 0x3820))) { leave }
                if or(iszero(eq(curIdx, 0)), iszero(eq(curH, root))) { leave }
                nextPtr := sibEnd
                good := 1
            }

            // ZERO-Fp5-mul Round-0 single-word (32 B = 8 uint32s) base-field INTT + 2W8 dot product against 0x9a00!
            function foldCoset3Round0Fp(w, qIdx) -> foldedVal8, nextPt {
                if and(or(w, add(w, BIAS8)), SIGN8) { fail(0x8288000d) }
                let invX := lookupRadix16(0x6700, qIdx, 5)
                nextPt := lookupRadix16(0x7100, qIdx, 5)
                let x0 := shr(224, w)
                let x1 := and(shr(192, w), MASK32)
                let e0 := add(x0, x1)
                let o0 := mulmod(sub(add(x0, P), x1), invX, P)
                x0 := and(shr(160, w), MASK32)
                x1 := and(shr(128, w), MASK32)
                let e1 := add(x0, x1)
                let o1 := mulmod(sub(add(x0, P), x1), mul(invX, INV_ZETA8_1), P)
                x0 := and(shr(96, w), MASK32)
                x1 := and(shr(64, w), MASK32)
                let e2 := add(x0, x1)
                let o2 := mulmod(sub(add(x0, P), x1), mul(invX, INV_ZETA8_2), P)
                x0 := and(shr(32, w), MASK32)
                x1 := and(w, MASK32)
                let e3 := add(x0, x1)
                let o3 := mulmod(sub(add(x0, P), x1), mul(invX, INV_ZETA8_3), P)
                // Keep inverse factors unreduced: invX^4 <2^124; final MULMODs reduce them.
                let ix2 := mul(invX, invX)
                let ix2z1 := mul(ix2, INV_ZETA8_1)
                let ee0 := add(e0, e1)
                let eo0 := mulmod(sub(add(e0, TWO_P), e1), ix2, P)
                let ee1 := add(e2, e3)
                let eo1 := mulmod(sub(add(e2, TWO_P), e3), ix2z1, P)
                let oe0 := add(o0, o1)
                let oo0 := mulmod(sub(add(o0, P), o1), ix2, P)
                let oe1 := add(o2, o3)
                let oo1 := mulmod(sub(add(o2, P), o3), ix2z1, P)
                let ix4 := mul(ix2, ix2)
                let c0 := add(ee0, ee1)
                let c1 := add(oe0, oe1)
                let c2 := add(eo0, eo1)
                let c3 := add(oo0, oo1)
                let c4 := mulmod(sub(add(ee0, FOUR_P), ee1), ix4, P)
                let c5 := mulmod(sub(add(oe0, TWO_P), oe1), ix4, P)
                let c6 := mulmod(sub(add(eo0, P), eo1), ix4, P)
                let c7 := mulmod(sub(add(oo0, P), oo1), ix4, P)
                let s0 := add(
                    add(add(mul(mload(0x9a00), c0), mul(mload(0x9a40), c1)), add(mul(mload(0x9a80), c2), mul(mload(0x9ac0), c3))),
                    add(add(mul(mload(0x9b00), c4), mul(mload(0x9b40), c5)), add(mul(mload(0x9b80), c6), mul(mload(0x9bc0), c7)))
                )
                let s1 := add(
                    add(add(mul(mload(0x9a20), c0), mul(mload(0x9a60), c1)), add(mul(mload(0x9aa0), c2), mul(mload(0x9ae0), c3))),
                    add(add(mul(mload(0x9b20), c4), mul(mload(0x9b60), c5)), add(mul(mload(0x9ba0), c6), mul(mload(0x9be0), c7)))
                )
                foldedVal8 := or(
                    mod(and(s0, MASK85), P),
                    or(shl(32, mod(and(shr(85, s0), MASK85), P)),
                    or(shl(64, mod(shr(170, s0), P)),
                    or(shl(96, mod(and(s1, MASK128), P)), shl(128, mod(shr(128, s1), P)))))
                )
            }

            // Unrolled Rounds 1, 2, 3 F_{p^5} coset fold (160B at 0x100, returns 8 * foldedVal!)
            function foldCoset3Fp5(qIdx, numChunks) -> foldedVal8, nextPt {
                let invX := lookupRadix16(0x6700, qIdx, numChunks)
                nextPt := lookupRadix16(0x7100, qIdx, numChunks)
                let invX2 := mulmod(invX, invX, P)
                let bad := 0
                let u := shr(96, mload(0x100))
                bad := or(bad, or(u, add(u, BIAS5)))
                let v := shr(96, mload(0x114))
                bad := or(bad, or(v, add(v, BIAS5)))
                let f0a, f0b := foldButterfly5To2W(u, v, invX, 0x6400)
                u := shr(96, mload(0x128))
                bad := or(bad, or(u, add(u, BIAS5)))
                v := shr(96, mload(0x13c))
                bad := or(bad, or(v, add(v, BIAS5)))
                let f1a, f1b := foldButterfly5To2W(u, v, mul(invX, INV_ZETA8_1), 0x6400)
                let g0a := 0
                let g0b := 0
                {
                    // Offsets are P multiples: K=2251805133119555, 2K=4503610266239110; every dy limb fits 85 bits.
                    let fc7Y := invX2
                    let s012 := add(f0a, f1a)
                    let s34 := add(f0b, f1b)
                    let dy012 := sub(add(mul(sub(add(f0a, 0x200004f440810c00000001000027a20408600000000800013d102043), f1a), fc7Y), 0x400009e88102180000000200004f440810c00000001000027a204086), s012)
                    let dy34 := sub(add(mul(sub(add(f0b, 0x800013d1020430000000000000000000800013d102043), f1b), fc7Y), 0x1000027a2040860000000000000000001000027a204086), s34)
                    let t0 := mod(and(dy012, MASK85), P)
                    let t1 := mod(and(shr(85, dy012), MASK85), P)
                    let t2 := mod(shr(170, dy012), P)
                    let t3 := mod(and(dy34, MASK128), P)
                    let t4 := mod(shr(128, dy34), P)
                    let t := or(t0, or(shl(51, t1), or(shl(102, t2), or(shl(153, t3), shl(204, t4)))))
                    let m := f7Mul(0x64a0, t)
                    let r0 := add(and(s012, MASK85), and(shr(0, m), 0x7ffffffffffff))
                    let r1 := add(and(shr(85, s012), MASK85), and(shr(51, m), 0x7ffffffffffff))
                    let r2 := add(shr(170, s012), and(shr(102, m), 0x7ffffffffffff))
                    let r3 := add(and(s34, MASK128), and(shr(153, m), 0x7ffffffffffff))
                    let r4 := add(shr(128, s34), and(shr(204, m), 0x7ffffffffffff))
                    g0a := or(r0, or(shl(85, r1), shl(170, r2)))
                    g0b := or(r3, shl(128, r4))
                }
                u := shr(96, mload(0x150))
                bad := or(bad, or(u, add(u, BIAS5)))
                v := shr(96, mload(0x164))
                bad := or(bad, or(v, add(v, BIAS5)))
                let f2a, f2b := foldButterfly5To2W(u, v, mul(invX, INV_ZETA8_2), 0x6400)
                u := shr(96, mload(0x178))
                bad := or(bad, or(u, add(u, BIAS5)))
                v := shr(96, mload(0x18c))
                bad := or(bad, or(v, add(v, BIAS5)))
                let f3a, f3b := foldButterfly5To2W(u, v, mul(invX, INV_ZETA8_3), 0x6400)
                let g1a := 0
                let g1b := 0
                {
                    // Offsets are P multiples: K=2251805133119555, 2K=4503610266239110; every dy limb fits 85 bits.
                    let fc7Y := mulmod(invX2, INV_ZETA8_1, P)
                    let s012 := add(f2a, f3a)
                    let s34 := add(f2b, f3b)
                    let dy012 := sub(add(mul(sub(add(f2a, 0x200004f440810c00000001000027a20408600000000800013d102043), f3a), fc7Y), 0x400009e88102180000000200004f440810c00000001000027a204086), s012)
                    let dy34 := sub(add(mul(sub(add(f2b, 0x800013d1020430000000000000000000800013d102043), f3b), fc7Y), 0x1000027a2040860000000000000000001000027a204086), s34)
                    let t0 := mod(and(dy012, MASK85), P)
                    let t1 := mod(and(shr(85, dy012), MASK85), P)
                    let t2 := mod(shr(170, dy012), P)
                    let t3 := mod(and(dy34, MASK128), P)
                    let t4 := mod(shr(128, dy34), P)
                    let t := or(t0, or(shl(51, t1), or(shl(102, t2), or(shl(153, t3), shl(204, t4)))))
                    let m := f7Mul(0x64a0, t)
                    let r0 := add(and(s012, MASK85), and(shr(0, m), 0x7ffffffffffff))
                    let r1 := add(and(shr(85, s012), MASK85), and(shr(51, m), 0x7ffffffffffff))
                    let r2 := add(shr(170, s012), and(shr(102, m), 0x7ffffffffffff))
                    let r3 := add(and(s34, MASK128), and(shr(153, m), 0x7ffffffffffff))
                    let r4 := add(shr(128, s34), and(shr(204, m), 0x7ffffffffffff))
                    g1a := or(r0, or(shl(85, r1), shl(170, r2)))
                    g1b := or(r3, shl(128, r4))
                }
                // AND distributes over OR: one sign mask validates all eight leaves.
                if and(bad, SIGN5) { fail(0x8288000d) }
                {
                    // Offsets are P multiples: K=6755409007239366, 2K=13510818014478732; every dy limb fits 85 bits.
                    let fc7Y := mulmod(invX2, invX2, P)
                    let s012 := add(g0a, g1a)
                    let s34 := add(g0b, g1b)
                    let dy012 := sub(add(mul(sub(add(g0a, 0x600008e8c1831800000003000047460c18c00000001800023a3060c6), g1a), fc7Y), 0xc00011d18306300000000600008e8c1831800000003000047460c18c), s012)
                    let dy34 := sub(add(mul(sub(add(g0b, 0x1800023a3060c60000000000000000001800023a3060c6), g1b), fc7Y), 0x3000047460c18c0000000000000000003000047460c18c), s34)
                    let t0 := mod(and(dy012, MASK85), P)
                    let t1 := mod(and(shr(85, dy012), MASK85), P)
                    let t2 := mod(shr(170, dy012), P)
                    let t3 := mod(and(dy34, MASK128), P)
                    let t4 := mod(shr(128, dy34), P)
                    let t := or(t0, or(shl(51, t1), or(shl(102, t2), or(shl(153, t3), shl(204, t4)))))
                    let m := f7Mul(0x6540, t)
                    let r0 := mod(add(and(s012, MASK85), and(shr(0, m), 0x7ffffffffffff)), P)
                    let r1 := mod(add(and(shr(85, s012), MASK85), and(shr(51, m), 0x7ffffffffffff)), P)
                    let r2 := mod(add(shr(170, s012), and(shr(102, m), 0x7ffffffffffff)), P)
                    let r3 := mod(add(and(s34, MASK128), and(shr(153, m), 0x7ffffffffffff)), P)
                    let r4 := mod(add(shr(128, s34), and(shr(204, m), 0x7ffffffffffff)), P)
                    foldedVal8 := or(r0, or(shl(32, r1), or(shl(64, r2), or(shl(96, r3), shl(128, r4)))))
                }
            }

            function kb7MulFixed(ptr, x) -> r {
                let m := f7Mul(ptr, f7Pack(x))
                r := or(mod(and(m, 0x7ffffffffffff), P), or(shl(32, mod(and(shr(51, m), 0x7ffffffffffff), P)), or(shl(64, mod(and(shr(102, m), 0x7ffffffffffff), P)), or(shl(96, mod(and(shr(153, m), 0x7ffffffffffff), P)), shl(128, mod(shr(204, m), P))))))
            }

            function evalPowKernel(alphaStartMem, count, z) -> acc {
                acc := 1
                let zPow := z
                for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                    let alphaPtr := add(alphaStartMem, shl(5, i))
                    let prepared := add(0x9c40, shl(1, sub(alphaPtr, 0x4a0)))
                    if lt(alphaPtr, 0x4a0) {
                        f7Prepare(mload(alphaPtr), 0x9c00)
                        prepared := 0x9c00
                    }
                    let factor := fp5Add(1, kb7MulFixed(prepared, fp5Sub(zPow, 1)))
                    switch i
                    case 0 { acc := factor }
                    default { acc := fp5Mul(acc, factor) }
                    if lt(add(i, 1), count) {
                        zPow := fp5Mul(zPow, zPow)
                    }
                }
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
                for { let ptr := add(0x7b00, 3584) } gt(ptr, 0x7b00) { ptr := sub(ptr, 512) } {
                    {
                        let s0 := add(
                            add(add(mul(w0, z8), mul(mload(add(ptr, 448)), z7)), add(mul(mload(add(ptr, 384)), z6), mul(mload(add(ptr, 320)), z5))),
                            add(add(mul(mload(add(ptr, 256)), z4), mul(mload(add(ptr, 192)), z3)), add(mul(mload(add(ptr, 128)), z2), add(mul(mload(add(ptr, 64)), zBase), mload(ptr))))
                        )
                        w0 := or(mod(and(s0, MASK85), P), or(shl(85, mod(and(shr(85, s0), MASK85), P)), shl(170, mod(shr(170, s0), P))))
                    }
                    {
                        let s1 := add(
                            add(add(mul(w1, z8), mul(mload(add(ptr, 480)), z7)), add(mul(mload(add(ptr, 416)), z6), mul(mload(add(ptr, 352)), z5))),
                            add(add(mul(mload(add(ptr, 288)), z4), mul(mload(add(ptr, 224)), z3)), add(mul(mload(add(ptr, 160)), z2), add(mul(mload(add(ptr, 96)), zBase), mload(add(ptr, 32)))))
                        )
                        w1 := or(mod(and(s1, MASK128), P), shl(128, mod(shr(128, s1), P)))
                    }
                }
                // Emit the last block directly in canonical 32-bit lanes.
                let ptr := 0x7b00
                let s0 := add(
                    add(add(mul(w0, z8), mul(mload(add(ptr, 448)), z7)), add(mul(mload(add(ptr, 384)), z6), mul(mload(add(ptr, 320)), z5))),
                    add(add(mul(mload(add(ptr, 256)), z4), mul(mload(add(ptr, 192)), z3)), add(mul(mload(add(ptr, 128)), z2), add(mul(mload(add(ptr, 64)), zBase), mload(ptr))))
                )
                let s1 := add(
                    add(add(mul(w1, z8), mul(mload(add(ptr, 480)), z7)), add(mul(mload(add(ptr, 416)), z6), mul(mload(add(ptr, 352)), z5))),
                    add(add(mul(mload(add(ptr, 288)), z4), mul(mload(add(ptr, 224)), z3)), add(mul(mload(add(ptr, 160)), z2), add(mul(mload(add(ptr, 96)), zBase), mload(add(ptr, 32)))))
                )
                acc := or(mod(and(s0, MASK85), P),
                    or(shl(32, mod(and(shr(85, s0), MASK85), P)),
                    or(shl(64, mod(shr(170, s0), P)),
                    or(shl(96, mod(and(s1, MASK128), P)), shl(128, mod(shr(128, s1), P))))))
            }

            function fail(code) {
                mstore(0x00, shl(224, code))
                revert(0x00, 4)
            }

            // ====== Profile Setup (mu0=18, k=3, 4 rounds, finalVars=6, powBits=30, logDomains=[23,22,20,18]) ======
            switch profileId
            case 1 {
                mstore(0xaa0, 21)
                mstore(0xac0, 15)
                mstore(0xae0, 13)
                mstore(0xb00, 12)
            }
            default {
                mstore(0xaa0, 41)
                mstore(0xac0, 30)
                mstore(0xae0, 26)
                mstore(0xb00, 23)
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
            mstore(0x80, 0x6c65616e5043532d574849522d4b6f616c6142656172352d7637000000000000)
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
                root0Out := root0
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
                    let pOff := add(0x6400, mul(s, 0xa0))
                    f7Prepare(alpha, pOff)
                    mstore(0x840, fp5Add(c0, kb7MulFixed(pOff, fp5Add(c1, kb7MulFixed(pOff, c2)))))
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
                        // Pre-scale finalCoeffs2W by 8 mod P so evalFinalPoly2W8 matches 8 * foldedVal directly!
                        let p2 := add(0x7b00, shl(6, i))
                        mstore(
                            p2,
                            or(
                                mulmod(and(w, MASK32), 8, P),
                                or(shl(85, mulmod(and(shr(32, w), MASK32), 8, P)), shl(170, mulmod(and(shr(64, w), MASK32), 8, P)))
                            )
                        )
                        mstore(
                            add(p2, 32),
                            or(mulmod(and(shr(96, w), MASK32), 8, P), shl(128, mulmod(shr(128, w), 8, P)))
                        )
                    }
                    cdPtr := add(cdPtr, 1280)
                }

                // PoW check (30 bits => top 30 bits zero => shr(226, st) == 0)
                {
                    if gt(add(cdPtr, 8), mload(0x7e0)) { fail(0x8288000a) }
                    let powWord := calldataload(cdPtr)
                    cdPtr := add(cdPtr, 8)
                    mstore(0x00, mload(0x860))
                    mstore(0x20, powWord)
                    let st := keccak256(0x00, 40)
                    if shr(226, st) { fail(0x8288000b) }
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

                // Read leaves, hash leaves, fold cosets into interleaved 0x3800 active[] & 0x4c00 foldedVals_x8[]
                switch r
                case 0 {
                    buildBlock3Table(mload(0x440), mload(0x460), mload(0x480), 0x9a00)
                    for { let qOff := 0 } lt(qOff, shl(5, numQ)) { qOff := add(qOff, 32) } {
                        let actOff := add(0x3800, qOff)
                        let qIdx := mload(add(0x1000, qOff))
                        if gt(add(cdPtr, 32), mload(0x7e0)) { fail(0x8288000c) }
                        let w := calldataload(cdPtr)
                        cdPtr := add(cdPtr, 32)
                        mstore(0x00, w)
                        mstore(actOff, qIdx)
                        mstore(add(actOff, 0x800), keccak256(0x00, 32))
                        let fv8, npt := foldCoset3Round0Fp(w, qIdx)
                        mstore(add(0x4c00, qOff), fv8)
                        mstore(add(ptDst, qOff), npt)
                    }
                }
                default {
                    for { let qOff := 0 } lt(qOff, shl(5, numQ)) { qOff := add(qOff, 32) } {
                        let actOff := add(0x3800, qOff)
                        let qIdx := mload(add(0x1000, qOff))
                        if gt(add(cdPtr, 160), mload(0x7e0)) { fail(0x8288000c) }
                        calldatacopy(0x100, cdPtr, 160)
                        mstore(actOff, qIdx)
                        mstore(add(actOff, 0x800), keccak256(0x100, 160))
                        cdPtr := add(cdPtr, 160)
                        let fv8, npt := foldCoset3Fp5(qIdx, numChunks)
                        mstore(add(0x4c00, qOff), fv8)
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
                    f7Prepare(gammaNext, 0x9c00)
                    let hPtr := add(0x4c00, shl(5, sub(numQ, 1)))
                    let h := mload(hPtr)
                    for { } gt(hPtr, 0x4c00) { } {
                        hPtr := sub(hPtr, 32)
                        h := fp5Add(kb7MulFixed(0x9c00, h), mload(hPtr))
                    }
                    // gamma*y + gamma^2*h/8 = gamma*(y + gamma*(h/8)).
                    let clm := fp5Add(mload(0x840), kb7MulFixed(0x9c00,
                        fp5Add(mload(0x880), kb7MulFixed(0x9c00, fp5Scale(h, INV_8)))))
                    mstore(0x840, clm)
                    mstore(0x820, mload(0x8a0))
                }

                if eq(r, 3) {
                    for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                        let expected8 := evalFinalPoly2W8(mload(add(0x3000, shl(5, q))))
                        if iszero(eq(mload(add(0x4c00, shl(5, q))), expected8)) { fail(0x8288000f) }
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
                    mstore(0x840, fp5Add(c0, fp5Mul(alpha, fp5Add(c1, fp5Mul(alpha, c2)))))
                }

                // Fold finalCoeffs in-place at alpha[12..17]
                let half := 64
                for { let s := 0 } lt(s, 6) { s := add(s, 1) } {
                    half := shr(1, half)
                    let a := mload(add(alphaFinalBase, shl(5, s)))
                    f7Prepare(a, 0x6400)
                    let endPtr := add(0x5600, shl(6, half))
                    for { let ptr := 0x5600 } lt(ptr, endPtr) { ptr := add(ptr, 64) } {
                        let f0 := mload(ptr)
                        let f1 := mload(add(ptr, 32))
                        let diff := fp5Sub(f1, f0)
                        let packed := f7Mul(0x6400, f7Pack(diff))
                        let prod := or(mod(and(packed, 0x7ffffffffffff), P), or(shl(32, mod(and(shr(51, packed), 0x7ffffffffffff), P)), or(shl(64, mod(and(shr(102, packed), 0x7ffffffffffff), P)), or(shl(96, mod(and(shr(153, packed), 0x7ffffffffffff), P)), shl(128, mod(shr(204, packed), P))))))
                        mstore(add(0x2b00, shr(1, ptr)), fp5Add(f0, prod))
                    }
                }
            }

            mstore(0x800, mload(0x5600))
            if iszero(eq(cdPtr, mload(0x7e0))) { fail(0x82880010) }

            // 6. Final W_total(allAlphas) using 5 shared Block-3 precomputed tables!
            buildBlock3Table(mload(0x4a0), mload(0x4c0), mload(0x4e0), 0x9000)
            buildBlock3Table(mload(0x500), mload(0x520), mload(0x540), 0x9200)
            buildBlock3Table(mload(0x560), mload(0x580), mload(0x5a0), 0x9400)
            buildBlock3Table(mload(0x5c0), mload(0x5e0), mload(0x600), 0x9600)
            buildBlock3Table(mload(0x620), mload(0x640), mload(0x660), 0x9800)

            let wTotal := fp5Add(1, fp5Mul(mload(0x440), fp5Sub(mload(0x7c0), 1)))
            for { let i := 1 } lt(i, 18) { i := add(i, 1) } {
                wTotal := fp5Mul(wTotal, fp5Sub(1, mload(add(0x440, shl(5, i)))))
            }

            for { let i := 3 } lt(i, 18) { i := add(i, 1) } {
                f7Prepare(mload(add(0x440, shl(5, i))), add(0x9c40, shl(6, sub(i, 3))))
            }

            // OOD0 (all 18 alphas)
            wTotal := fp5Add(wTotal, fp5Mul(mload(0x740), evalPowKernel(0x440, 18, mload(0x6c0))))

            // Round 0->1 OOD1 + q0 shifts (5 blocks starting at 0x9000)
            {
                let q0 := mload(0xaa0)
                let g1 := mload(0x760)
                wTotal := fp5Add(wTotal, fp5Mul(g1, evalPowKernel(0x4a0, 15, mload(0x6e0))))
                f7Prepare(g1, 0x9c00)
                let shiftPtr := add(0x1800, shl(5, sub(q0, 1)))
                let h := evalPowKernelBlock3(0x9000, 5, mload(shiftPtr))
                for { } gt(shiftPtr, 0x1800) { } {
                    shiftPtr := sub(shiftPtr, 32)
                    h := fp5Add(kb7MulFixed(0x9c00, h), evalPowKernelBlock3(0x9000, 5, mload(shiftPtr)))
                }
                wTotal := fp5Add(wTotal, fp5Mul(fp5Mul(g1, g1), h))
            }

            // Round 1->2 OOD2 + q1 shifts (4 blocks starting at 0x9200)
            {
                let q1 := mload(0xac0)
                let g2 := mload(0x780)
                wTotal := fp5Add(wTotal, fp5Mul(g2, evalPowKernel(0x500, 12, mload(0x700))))
                f7Prepare(g2, 0x9c00)
                let shiftPtr := add(0x2000, shl(5, sub(q1, 1)))
                let h := evalPowKernelBlock3(0x9200, 4, mload(shiftPtr))
                for { } gt(shiftPtr, 0x2000) { } {
                    shiftPtr := sub(shiftPtr, 32)
                    h := fp5Add(kb7MulFixed(0x9c00, h), evalPowKernelBlock3(0x9200, 4, mload(shiftPtr)))
                }
                wTotal := fp5Add(wTotal, fp5Mul(fp5Mul(g2, g2), h))
            }

            // Round 2->3 OOD3 + q2 shifts (3 blocks starting at 0x9400)
            {
                let q2 := mload(0xae0)
                let g3 := mload(0x7a0)
                wTotal := fp5Add(wTotal, fp5Mul(g3, evalPowKernel(0x560, 9, mload(0x720))))
                f7Prepare(g3, 0x9c00)
                let shiftPtr := add(0x2800, shl(5, sub(q2, 1)))
                let h := evalPowKernelBlock3(0x9400, 3, mload(shiftPtr))
                for { } gt(shiftPtr, 0x2800) { } {
                    shiftPtr := sub(shiftPtr, 32)
                    h := fp5Add(kb7MulFixed(0x9c00, h), evalPowKernelBlock3(0x9400, 3, mload(shiftPtr)))
                }
                wTotal := fp5Add(wTotal, fp5Mul(fp5Mul(g3, g3), h))
            }

            ok := eq(mload(0x840), fp5Mul(mload(0x800), wTotal))
        }
    }
}
