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
                for { let c := 0 } lt(c, numChunks) { c := add(c, 1) } {
                    let rem := sub(depth, shl(2, c))
                    let width := 4
                    if lt(rem, 4) { width := rem }
                    let shift := sub(rem, width)
                    let step := fpPow2Exp(base, shift)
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

            // Build 8-coeff 2W table for (1+a0*(z-1))*(1+a1*(z^2-1))*(1+a2*(z^4-1)) in ONLY 6 Fp5 muls!
            function buildBlock3Table(a0, a1, a2, dst) {
                let d0 := fp5Sub(1, a0)
                let e10 := fp5Mul(d0, a1)
                let e00 := fp5Sub(d0, e10)
                let e11 := fp5Mul(a0, a1)
                let e01 := fp5Sub(a0, e11)
                let c4 := fp5Mul(e00, a2)
                store2W(dst, fp5Sub(e00, c4))
                store2W(add(dst, 256), c4)
                let c5 := fp5Mul(e01, a2)
                store2W(add(dst, 64), fp5Sub(e01, c5))
                store2W(add(dst, 320), c5)
                let c6 := fp5Mul(e10, a2)
                store2W(add(dst, 128), fp5Sub(e10, c6))
                store2W(add(dst, 384), c6)
                let c7 := fp5Mul(e11, a2)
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
                {
                    let f0, f1, f2, f3, f4, nextZ := k7EvalBlock(tableStartMem, z)
                    a01 := or(f0, shl(64, f1))
                    a2 := f2
                    a34 := or(f3, shl(64, f4))
                    z := nextZ
                }
                for { let ptr := add(tableStartMem, 512) } lt(ptr, endPtr) { ptr := add(ptr, 512) } {
                    let f0, f1, f2, f3, f4, nextZ := k7EvalBlock(ptr, z)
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
                    z := nextZ
                }
                acc := or(
                    and(a01, MASK32),
                    or(shl(32, shr(64, a01)),
                    or(shl(64, a2),
                    or(shl(96, and(a34, MASK32)), shl(128, shr(64, a34)))))
                )
            }

            // Stage-0 F_{p^5} butterfly from packed SWAR u, v -> returning 2W (r012, r34) directly!
            function foldButterfly5To2W(u, v, yInv, aPtr) -> r012, r34 {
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
                let r0 := mod(sub(add(add(OFF5, add(and(s012, MASK85), and(wLo, MASK64))), c5), c8), P)
                let r1 := mod(add(add(and(shr(85, s012), MASK85), and(shr(64, wLo), MASK64)), c6), P)
                let r2 := mod(add(sub(add(OFF5, add(shr(170, s012), and(shr(128, wLo), MASK64))), c5), add(c7, c8)), P)
                let r3 := mod(add(sub(add(OFF5, add(and(s34, MASK128), shr(192, wLo))), c6), c8), P)
                let r4 := mod(sub(add(OFF5, add(shr(128, s34), c4)), c7), P)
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
                let r0 := mod(sub(add(add(OFF5, add(and(s012, MASK85), and(wLo, MASK64))), c5), c8), P)
                let r1 := mod(add(add(and(shr(85, s012), MASK85), and(shr(64, wLo), MASK64)), c6), P)
                let r2 := mod(add(sub(add(OFF5, add(shr(170, s012), and(shr(128, wLo), MASK64))), c5), add(c7, c8)), P)
                let r3 := mod(add(sub(add(OFF5, add(and(s34, MASK128), shr(192, wLo))), c6), c8), P)
                let r4 := mod(sub(add(OFF5, add(shr(128, s34), c4)), c7), P)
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

            // Interleaved 64B pointer-strided multiproof verifier + register-only single-path fast loop!
            function verifyMultiproofSorted(root, depth, numQ, ptr, endPtr) -> nextPtr, good {
                if gt(add(ptr, 2), endPtr) { leave }
                let numSib := shr(240, calldataload(ptr))
                let sibPtr := add(ptr, 2)
                let sibEnd := add(sibPtr, shl(5, numSib))
                if gt(sibEnd, endPtr) { leave }
                let activeEnd := add(0x3800, shl(6, numQ))
                let d := 0
                for {} and(lt(d, depth), gt(activeEnd, 0x3840)) { d := add(d, 1) } {
                    let outP := 0x3800
                    let p := 0x3800
                    for {} lt(p, activeEnd) {} {
                        let idx := mload(p)
                        let h := mload(add(p, 32))
                        let parent := shr(1, idx)
                        let pNext := add(p, 64)
                        let hasSib := 0
                        if lt(pNext, activeEnd) {
                            if eq(shr(1, mload(pNext)), parent) {
                                hasSib := 1
                                mstore(0x00, h)
                                mstore(0x20, mload(add(pNext, 32)))
                                mstore(outP, parent)
                                mstore(add(outP, 32), keccak256(0x00, 0x40))
                                outP := add(outP, 64)
                                p := add(p, 128)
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
                            mstore(outP, parent)
                            mstore(add(outP, 32), keccak256(0x00, 0x40))
                            outP := add(outP, 64)
                            p := pNext
                        }
                    }
                    activeEnd := outP
                }
                // Single-path register-only loop for remaining top levels!
                let curIdx := mload(0x3800)
                let curH := mload(0x3820)
                for {} lt(d, depth) { d := add(d, 1) } {
                    if iszero(lt(sibPtr, sibEnd)) { leave }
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
                if or(iszero(eq(sibPtr, sibEnd)), iszero(eq(activeEnd, 0x3840))) { leave }
                if or(iszero(eq(curIdx, 0)), iszero(eq(curH, root))) { leave }
                nextPtr := sibEnd
                good := 1
            }

            // ZERO-Fp5-mul Round-0 single-word (32 B = 8 uint32s) base-field INTT + 2W8 dot product against 0x9a00!
            function foldCoset3Round0Fp(w, qIdx) -> foldedVal8, nextPt {
                if or(and(w, SIGN8), and(add(w, BIAS8), SIGN8)) { fail(0x8288000d) }
                let invX := lookupRadix16(0x6700, qIdx, 5)
                nextPt := lookupRadix16(0x7100, qIdx, 5)
                let x0 := shr(224, w)
                let x1 := and(shr(192, w), MASK32)
                let e0 := add(x0, x1)
                let o0 := mulmod(sub(add(x0, P), x1), invX, P)
                x0 := and(shr(160, w), MASK32)
                x1 := and(shr(128, w), MASK32)
                let e1 := add(x0, x1)
                let o1 := mulmod(sub(add(x0, P), x1), mulmod(invX, INV_ZETA8_1, P), P)
                x0 := and(shr(96, w), MASK32)
                x1 := and(shr(64, w), MASK32)
                let e2 := add(x0, x1)
                let o2 := mulmod(sub(add(x0, P), x1), mulmod(invX, INV_ZETA8_2, P), P)
                x0 := and(shr(32, w), MASK32)
                x1 := and(w, MASK32)
                let e3 := add(x0, x1)
                let o3 := mulmod(sub(add(x0, P), x1), mulmod(invX, INV_ZETA8_3, P), P)
                let ix2 := mulmod(invX, invX, P)
                let ix2z1 := mulmod(ix2, INV_ZETA8_1, P)
                let ee0 := add(e0, e1)
                let eo0 := mulmod(sub(add(e0, TWO_P), e1), ix2, P)
                let ee1 := add(e2, e3)
                let eo1 := mulmod(sub(add(e2, TWO_P), e3), ix2z1, P)
                let oe0 := add(o0, o1)
                let oo0 := mulmod(sub(add(o0, P), o1), ix2, P)
                let oe1 := add(o2, o3)
                let oo1 := mulmod(sub(add(o2, P), o3), ix2z1, P)
                let ix4 := mulmod(ix2, ix2, P)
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
                let u := shr(96, mload(0x100))
                if or(and(u, SIGN5), and(add(u, BIAS5), SIGN5)) { fail(0x8288000d) }
                let v := shr(96, mload(0x114))
                if or(and(v, SIGN5), and(add(v, BIAS5), SIGN5)) { fail(0x8288000d) }
                let f0a, f0b := foldButterfly5To2W(u, v, invX, 0x6400)
                u := shr(96, mload(0x128))
                if or(and(u, SIGN5), and(add(u, BIAS5), SIGN5)) { fail(0x8288000d) }
                v := shr(96, mload(0x13c))
                if or(and(v, SIGN5), and(add(v, BIAS5), SIGN5)) { fail(0x8288000d) }
                let f1a, f1b := foldButterfly5To2W(u, v, mulmod(invX, INV_ZETA8_1, P), 0x6400)
                let g0a, g0b := foldButterfly2WTo2W(f0a, f0b, f1a, f1b, invX2, 0x64a0)
                u := shr(96, mload(0x150))
                if or(and(u, SIGN5), and(add(u, BIAS5), SIGN5)) { fail(0x8288000d) }
                v := shr(96, mload(0x164))
                if or(and(v, SIGN5), and(add(v, BIAS5), SIGN5)) { fail(0x8288000d) }
                let f2a, f2b := foldButterfly5To2W(u, v, mulmod(invX, INV_ZETA8_2, P), 0x6400)
                u := shr(96, mload(0x178))
                if or(and(u, SIGN5), and(add(u, BIAS5), SIGN5)) { fail(0x8288000d) }
                v := shr(96, mload(0x18c))
                if or(and(v, SIGN5), and(add(v, BIAS5), SIGN5)) { fail(0x8288000d) }
                let f3a, f3b := foldButterfly5To2W(u, v, mulmod(invX, INV_ZETA8_3, P), 0x6400)
                let g1a, g1b := foldButterfly2WTo2W(f2a, f2b, f3a, f3b, mulmod(invX2, INV_ZETA8_1, P), 0x64a0)
                foldedVal8 := foldButterfly2WToSwar(g0a, g0b, g1a, g1b, mulmod(invX2, invX2, P), 0x6540)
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
                mstore(0xaa0, 22)
                mstore(0xac0, 16)
                mstore(0xae0, 14)
                mstore(0xb00, 13)
            }
            default {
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
                    let a01 := or(and(alpha, MASK32), shl(64, and(shr(32, alpha), MASK32)))
                    let a2 := and(shr(64, alpha), MASK32)
                    let a34 := or(and(shr(96, alpha), MASK32), shl(64, shr(128, alpha)))
                    let pOff := add(0x6400, mul(s, 0xa0))
                    mstore(pOff, a01)
                    mstore(add(pOff, 0x20), or(a01, shl(128, a2)))
                    mstore(add(pOff, 0x40), a34)
                    mstore(add(pOff, 0x60), or(a2, shl(64, a34)))
                    mstore(add(pOff, 0x80), a2)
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

                // Read leaves, hash leaves, fold cosets into interleaved 0x3800 active[] & 0x4c00 foldedVals_x8[]
                switch r
                case 0 {
                    buildBlock3Table(mload(0x440), mload(0x460), mload(0x480), 0x9a00)
                    for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                        let qOff := shl(5, q)
                        let actOff := add(0x3800, shl(6, q))
                        let qIdx := mload(add(0x1000, qOff))
                        if gt(add(cdPtr, 32), mload(0x7e0)) { fail(0x8288000c) }
                        let w := calldataload(cdPtr)
                        cdPtr := add(cdPtr, 32)
                        mstore(0x00, w)
                        mstore(actOff, qIdx)
                        mstore(add(actOff, 32), keccak256(0x00, 32))
                        let fv8, npt := foldCoset3Round0Fp(w, qIdx)
                        mstore(add(0x4c00, qOff), fv8)
                        mstore(add(ptDst, qOff), npt)
                    }
                }
                default {
                    for { let q := 0 } lt(q, numQ) { q := add(q, 1) } {
                        let qOff := shl(5, q)
                        let actOff := add(0x3800, shl(6, q))
                        let qIdx := mload(add(0x1000, qOff))
                        if gt(add(cdPtr, 160), mload(0x7e0)) { fail(0x8288000c) }
                        calldatacopy(0x100, cdPtr, 160)
                        mstore(actOff, qIdx)
                        mstore(add(actOff, 32), keccak256(0x100, 160))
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
                    let clm := fp5Add(mload(0x840), fp5Mul(gammaNext, mload(0x880)))
                    let h := mload(add(0x4c00, shl(5, sub(numQ, 1))))
                    for { let q := sub(numQ, 1) } gt(q, 0) { } {
                        q := sub(q, 1)
                        h := fp5Add(fp5Mul(h, gammaNext), mload(add(0x4c00, shl(5, q))))
                    }
                    clm := fp5Add(clm, fp5Mul(fp5Scale(fp5Mul(gammaNext, gammaNext), INV_8), h))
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

            // OOD0 (all 18 alphas)
            wTotal := fp5Add(wTotal, fp5Mul(mload(0x740), evalPowKernel(0x440, 18, mload(0x6c0))))

            // Round 0->1 OOD1 + q0 shifts (5 blocks starting at 0x9000)
            {
                let q0 := mload(0xaa0)
                let g1 := mload(0x760)
                wTotal := fp5Add(wTotal, fp5Mul(g1, evalPowKernel(0x4a0, 15, mload(0x6e0))))
                let h := evalPowKernelBlock3(0x9000, 5, mload(add(0x1800, shl(5, sub(q0, 1)))))
                for { let q := sub(q0, 1) } gt(q, 0) { } {
                    q := sub(q, 1)
                    h := fp5Add(fp5Mul(h, g1), evalPowKernelBlock3(0x9000, 5, mload(add(0x1800, shl(5, q)))))
                }
                wTotal := fp5Add(wTotal, fp5Mul(fp5Mul(g1, g1), h))
            }

            // Round 1->2 OOD2 + q1 shifts (4 blocks starting at 0x9200)
            {
                let q1 := mload(0xac0)
                let g2 := mload(0x780)
                wTotal := fp5Add(wTotal, fp5Mul(g2, evalPowKernel(0x500, 12, mload(0x700))))
                let h := evalPowKernelBlock3(0x9200, 4, mload(add(0x2000, shl(5, sub(q1, 1)))))
                for { let q := sub(q1, 1) } gt(q, 0) { } {
                    q := sub(q, 1)
                    h := fp5Add(fp5Mul(h, g2), evalPowKernelBlock3(0x9200, 4, mload(add(0x2000, shl(5, q)))))
                }
                wTotal := fp5Add(wTotal, fp5Mul(fp5Mul(g2, g2), h))
            }

            // Round 2->3 OOD3 + q2 shifts (3 blocks starting at 0x9400)
            {
                let q2 := mload(0xae0)
                let g3 := mload(0x7a0)
                wTotal := fp5Add(wTotal, fp5Mul(g3, evalPowKernel(0x560, 9, mload(0x720))))
                let h := evalPowKernelBlock3(0x9400, 3, mload(add(0x2800, shl(5, sub(q2, 1)))))
                for { let q := sub(q2, 1) } gt(q, 0) { } {
                    q := sub(q, 1)
                    h := fp5Add(fp5Mul(h, g3), evalPowKernelBlock3(0x9400, 3, mload(add(0x2800, shl(5, q)))))
                }
                wTotal := fp5Add(wTotal, fp5Mul(fp5Mul(g3, g3), h))
            }

            ok := eq(mload(0x840), fp5Mul(mload(0x800), wTotal))
        }
    }
}
