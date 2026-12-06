/**
 * WHIR over KoalaBear^5 128-Bit Soundness Calculator.
 *
 * Computes exact per-round and union-bound total security bits under BOTH:
 *  1) Conjectured Mutual Correlated Agreement (MCA / UD capacity delta = 1 - rho):
 *       eps_query_r = rho_r^{q_r} * 2^{-powBits_r}
 *       bits_query_r = q_r * log2(1 / rho_r) + powBits_r
 *  2) Proven Johnson / List-Decoding Bound (delta = 1 - sqrt(rho) - eta):
 *       eps_query_r = (sqrt(rho_r))^{q_r} * 2^{-powBits_r}  (with optional slack eta_r)
 *       bits_query_r = q_r * 0.5 * log2(1 / rho_r) + powBits_r
 *
 * Also accounts for all Schwartz-Zippel field terms over |F_{p^5}| = p^5 ~= 2^154.948:
 *  - Sumcheck error: (2 * k) / p^5 per round (degree-2 univariate sumcheck over k vars)
 *  - OOD evaluation error: 2^{mu_r} / p^5 per round
 *  - Folding proximity SZ term: (2^k * |D_r|) / p^5 per round
 *
 * Reference: Arnon-Chiesa-Fenzi-Yogev "WHIR" & Coratger-Fenzi rate-shifting WHIR (1/8 -> 1/16 -> 1/32).
 */

import { P } from './koalabear5.mjs';

export const LOG2_FP5 = 5 * Math.log2(Number(P)); // ~= 154.9482 bits

/**
 * Computes detailed per-round and union-bound soundness breakdown for a WHIR profile.
 */
export function evaluateWhirSoundness(profile) {
  const {
    name,
    mu0,
    kFold,
    logDomains, // e.g. [21, 18, 15] => rates 1/8, 1/16, 1/32
    queries,    // e.g. [36, 27, 22]
    powBits,    // scalar or array per round
    finalVars = mu0 - kFold * queries.length,
    johnsonSlack = 0, // optional eta > 0 slack for Johnson bound
  } = profile;

  const numRounds = queries.length;
  if (logDomains.length !== numRounds) {
    throw new Error('logDomains.length must equal queries.length');
  }

  const rounds = [];
  let sumMcaErr = 0;
  let sumJohnsonErr = 0;
  let sumSzErr = 0;

  for (let r = 0; r < numRounds; r++) {
    const muR = mu0 - kFold * r;
    const logDomR = logDomains[r];
    const logRateInv = logDomR - muR; // log2(1 / rho_r)
    const rhoR = Math.pow(2, -logRateInv);
    const sqrtRhoR = Math.pow(2, -0.5 * logRateInv);
    const qR = queries[r];
    const powR = Array.isArray(powBits) ? powBits[r] : powBits;

    // Query soundness bits & error probabilities
    const mcaQueryBits = qR * logRateInv + powR;
    const mcaQueryErr = Math.pow(2, -mcaQueryBits);

    const effBaseJ = sqrtRhoR + johnsonSlack;
    const johnsonQueryBits = -qR * Math.log2(effBaseJ) + powR;
    const johnsonQueryErr = Math.pow(2, -johnsonQueryBits);

    // Schwartz-Zippel terms over |F_{p^5}| = 2^{LOG2_FP5}
    // Folding SZ term: (2^k * |D_r|) / p^5
    const foldSzBits = LOG2_FP5 - (kFold + logDomR);
    const foldSzErr = Math.pow(2, -foldSzBits);

    // OOD SZ term: 2^{mu_r} / p^5
    const oodSzBits = LOG2_FP5 - muR;
    const oodSzErr = Math.pow(2, -oodSzBits);

    // Sumcheck SZ term: (2 * kFold) / p^5
    const sumcheckSzBits = LOG2_FP5 - Math.log2(2 * kFold);
    const sumcheckSzErr = Math.pow(2, -sumcheckSzBits);

    const roundSzErr = foldSzErr + oodSzErr + sumcheckSzErr;
    sumSzErr += roundSzErr;
    sumMcaErr += mcaQueryErr + roundSzErr;
    sumJohnsonErr += johnsonQueryErr + roundSzErr;

    rounds.push({
      round: r,
      muR,
      logDomain: logDomR,
      domainSize: 2 ** logDomR,
      cosets: 2 ** (logDomR - kFold),
      treeDepth: logDomR - kFold,
      rateStr: `1/${2 ** logRateInv}`,
      logRateInv,
      queries: qR,
      powBits: powR,
      mcaQueryBits: Number(mcaQueryBits.toFixed(2)),
      johnsonQueryBits: Number(johnsonQueryBits.toFixed(2)),
      foldSzBits: Number(foldSzBits.toFixed(2)),
      oodSzBits: Number(oodSzBits.toFixed(2)),
      sumcheckSzBits: Number(sumcheckSzBits.toFixed(2)),
    });
  }

  // Final sumcheck over remaining `finalVars` variables
  if (finalVars > 0) {
    const finalScErr = Math.pow(2, -(LOG2_FP5 - Math.log2(2 * finalVars)));
    sumSzErr += finalScErr;
    sumMcaErr += finalScErr;
    sumJohnsonErr += finalScErr;
  }

  const totalMcaBits = -Math.log2(sumMcaErr);
  const totalJohnsonBits = -Math.log2(sumJohnsonErr);
  const totalSzBits = -Math.log2(sumSzErr);

  const totalQueries = queries.reduce((a, b) => a + b, 0);
  const estCosetBytes = totalQueries * 320;
  const estSiblingBytes = rounds.reduce((acc, rd) => acc + rd.queries * rd.treeDepth * 32 * 0.72, 0);
  const estProofBytes = Math.round(
    estCosetBytes + estSiblingBytes + mu0 * 60 + (2 ** finalVars) * 20 + numRounds * 60 + 64
  );

  return {
    name,
    mu0,
    kFold,
    finalVars,
    log2Fp5: Number(LOG2_FP5.toFixed(3)),
    rounds,
    totalQueries,
    estProofBytes,
    totalSzBits: Number(totalSzBits.toFixed(2)),
    totalMcaBits: Number(totalMcaBits.toFixed(2)),
    totalJohnsonBits: Number(totalJohnsonBits.toFixed(2)),
    meetsMca128: totalMcaBits >= 128,
    meetsJohnson128: totalJohnsonBits >= 128,
  };
}

export const PROFILES = {
  M1_TOY: {
    id: 0,
    name: 'M1-Baseline (Toy, ~22-28b)',
    mu0: 12,
    kFold: 4,
    logDomains: [15, 11, 7], // rates 1/8, 1/8, 1/8
    queries: [4, 3, 2],
    powBits: 16,
    finalVars: 0,
  },
  MCA_128: {
    id: 1,
    name: 'MCA-128 (mu0=18, rate 1/8->1/16->1/32, pow=22)',
    mu0: 18,
    kFold: 4,
    logDomains: [21, 18, 15], // rates 1/8, 1/16, 1/32
    queries: [36, 27, 22],    // 36*3+22=130, 27*4+22=130, 22*5+22=132 -> union 128.86b
    powBits: 22,
    finalVars: 6,
  },
  JOHNSON_128: {
    id: 2,
    name: 'Johnson-128 (mu0=18, rate 1/16->1/32->1/64, pow=22)',
    mu0: 18,
    kFold: 4,
    logDomains: [22, 19, 16], // rates 1/16, 1/32, 1/64
    queries: [56, 45, 37],    // 56*2+22=134, 45*2.5+22=134.5, 37*3+22=133 -> union 128.60b
    powBits: 22,
    finalVars: 6,
  },
  JOHNSON_128_RATE18: {
    id: 3,
    name: 'Johnson-128-Rate1/8 (mu0=18, rate 1/8->1/16->1/32, pow=22)',
    mu0: 18,
    kFold: 4,
    logDomains: [21, 18, 15], // rates 1/8, 1/16, 1/32
    queries: [72, 54, 44],    // 72*1.5+22=130, 54*2+22=130, 44*2.5+22=132 -> union 128.86b
    powBits: 22,
    finalVars: 6,
  },
  MCA_128_MU20: {
    id: 4,
    name: 'MCA-128-mu20 (mu0=20, rate 1/8->1/16->1/32, pow=22)',
    mu0: 20,
    kFold: 4,
    logDomains: [23, 20, 17], // rates 1/8, 1/16, 1/32
    queries: [36, 27, 22],
    powBits: 22,
    finalVars: 8,
  },
  // LeanPcs8288VerifierV4: fold arity 8, four rounds, 24-bit grinding per round.
  V4_MCA_128: {
    id: 1,
    name: 'V4 MCA-128 (mu0=18, k=3, rate 1/32->1/128->1/256->1/512, pow=24)',
    mu0: 18,
    kFold: 3,
    logDomains: [23, 22, 20, 18],
    queries: [22, 16, 14, 13],
    powBits: 24,
    finalVars: 6,
  },
  V4_JOHNSON_128: {
    id: 2,
    name: 'V4 Johnson-128 (mu0=18, k=3, rate 1/32->1/128->1/256->1/512, pow=24)',
    mu0: 18,
    kFold: 3,
    logDomains: [23, 22, 20, 18],
    queries: [44, 32, 28, 25],
    powBits: 24,
    finalVars: 6,
  },
  V7_MCA_128: {
    id: 1,
    name: 'V7 MCA-128 (mu0=18, k=3, rate 1/32->1/128->1/256->1/2048, pow=30)',
    mu0: 18, kFold: 3, logDomains: [23, 22, 20, 20],
    queries: [21, 15, 13, 10], powBits: 30, finalVars: 6,
  },
  V7_JOHNSON_128: {
    id: 2,
    name: 'V7 Johnson-128 (mu0=18, k=3, rate 1/32->1/128->1/256->1/2048, pow=30)',
    mu0: 18, kFold: 3, logDomains: [23, 22, 20, 20],
    queries: [42, 30, 26, 19], powBits: 30, finalVars: 6,
  },
};

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const key of Object.keys(PROFILES)) {
    const res = evaluateWhirSoundness(PROFILES[key]);
    console.log(`\n=== ${res.name} ===`);
    console.log({
      totalQueries: res.totalQueries,
      estProofBytes: res.estProofBytes,
      totalSzBits: res.totalSzBits,
      totalMcaBits: res.totalMcaBits,
      totalJohnsonBits: res.totalJohnsonBits,
      meetsMca128: res.meetsMca128,
      meetsJohnson128: res.meetsJohnson128,
    });
    console.table(res.rounds.map((r) => ({
      r: r.round,
      mu: r.muR,
      dom: `2^${r.logDomain}`,
      rate: r.rateStr,
      q: r.queries,
      pow: r.powBits,
      mcaBits: r.mcaQueryBits,
      johnBits: r.johnsonQueryBits,
      foldSZ: r.foldSzBits,
      oodSZ: r.oodSzBits,
    })));
  }
}
