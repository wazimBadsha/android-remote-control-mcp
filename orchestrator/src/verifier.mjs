import crypto from 'node:crypto';
import { hashStepPayload } from './approval.mjs';
import { RiskTier } from './policy.mjs';

const DEFAULT_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

/**
 * Produces a normalized SHA-256 fingerprint of a screen text snapshot for stale-UI detection.
 * Collapses volatile whitespace so layout jitter doesn't cause false positives.
 * @param {string} screenText
 * @returns {string}
 */
export function screenFingerprint(screenText) {
  const normalized = String(screenText ?? '')
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .trim();
  return crypto.createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 24);
}

/**
 * Evaluates postconditions and stale-screen state after a step runs.
 * Never returns VERIFIED unless explicit postcondition evidence confirms success.
 * @param {{
 *   step: object,
 *   beforeFingerprint: string | null,
 *   afterFingerprint: string | null,
 *   afterScreenText: string | null,
 *   toolError: boolean,
 *   toolText: string,
 * }} input
 */
export function verifyStepResult(input) {
  const { step, beforeFingerprint, afterFingerprint, afterScreenText, toolError, toolText } = input;

  if (toolError) {
    return {
      status: 'FAILED',
      staleDetected: false,
      evidence: `Tool returned error: ${String(toolText ?? '').slice(0, 200)}`,
    };
  }

  const screenChanged =
    beforeFingerprint !== null &&
    afterFingerprint !== null &&
    beforeFingerprint !== afterFingerprint;

  const expect = step.expect ?? {};

  if (expect.textIncludes) {
    const haystack = String(afterScreenText ?? toolText ?? '').toLowerCase();
    const needle = String(expect.textIncludes).toLowerCase();
    if (haystack.includes(needle)) {
      return {
        status: 'VERIFIED',
        staleDetected: false,
        evidence: `Postcondition matched expected text marker '${expect.textIncludes}'.`,
      };
    }
    return {
      status: screenChanged ? 'UNVERIFIED' : 'STALE_UI',
      staleDetected: !screenChanged,
      evidence: screenChanged
        ? `Screen changed, but expected text marker '${expect.textIncludes}' was not observed.`
        : `Screen fingerprint remained unchanged (${afterFingerprint}) and '${expect.textIncludes}' was absent.`,
    };
  }

  if (expect.screenMustChange || (step.riskTier !== RiskTier.READ_ONLY && expect.verifyScreen !== false)) {
    if (beforeFingerprint && afterFingerprint) {
      if (screenChanged) {
        return {
          status: 'VERIFIED',
          staleDetected: false,
          evidence: `Screen state transitioned (${beforeFingerprint} -> ${afterFingerprint}).`,
        };
      }
      return {
        status: 'STALE_UI',
        staleDetected: true,
        evidence: `Screen fingerprint unchanged (${afterFingerprint}); refusing to claim success.`,
      };
    }
    return {
      status: 'UNVERIFIED',
      staleDetected: false,
      evidence: 'No before/after screen snapshot available to verify mutation.',
    };
  }

  if (step.riskTier === RiskTier.READ_ONLY) {
    const hasContent = String(toolText ?? '').trim().length > 0;
    return {
      status: hasContent ? 'VERIFIED' : 'UNVERIFIED',
      staleDetected: false,
      evidence: hasContent
        ? `Read-only tool returned ${String(toolText).length} chars.`
        : 'Read-only tool returned empty output.',
    };
  }

  return {
    status: 'UNVERIFIED',
    staleDetected: false,
    evidence: 'Insufficient postcondition evidence to mark step VERIFIED.',
  };
}

/**
 * Caller-scoped idempotency ledger preventing duplicate side effects across retries or callers.
 * Keyed by `(callerId, stepId)`. Rejects reuse with a different payload hash.
 */
export class IdempotencyLedger {
  /** @param {{ ttlMs?: number, now?: () => number }} [options] */
  constructor(options = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_IDEMPOTENCY_TTL_MS;
    this.now = options.now ?? (() => Date.now());
    /** @type {Map<string, { payloadHash: string, outcome: object, recordedAt: number }>} */
    this.entries = new Map();
  }

  /**
   * Checks prior execution for `(callerId, step)`.
   * @param {string} callerId
   * @param {object} step
   */
  check(callerId, step) {
    this.#purge();
    const compositeKey = `${callerId}::${step.id}`;
    const existing = this.entries.get(compositeKey);
    if (!existing) return { hit: false, payloadConflict: false, outcome: null };
    const hash = hashStepPayload(step);
    if (existing.payloadHash !== hash) {
      return { hit: true, payloadConflict: true, outcome: null };
    }
    return { hit: true, payloadConflict: false, outcome: existing.outcome };
  }

  /**
   * Records a verified or failed-with-unknown-outcome result.
   * @param {string} callerId
   * @param {object} step
   * @param {object} outcome
   */
  record(callerId, step, outcome) {
    this.#purge();
    const compositeKey = `${callerId}::${step.id}`;
    this.entries.set(compositeKey, {
      payloadHash: hashStepPayload(step),
      outcome,
      recordedAt: this.now(),
    });
  }

  #purge() {
    const now = this.now();
    for (const [k, v] of this.entries.entries()) {
      if (now - v.recordedAt >= this.ttlMs) this.entries.delete(k);
    }
  }
}
