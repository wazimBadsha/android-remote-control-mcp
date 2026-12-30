import crypto from 'node:crypto';

const DEFAULT_APPROVAL_TTL_MS = 5 * 60 * 1000;

/**
 * Returns a deterministic canonical JSON string with sorted object keys at every depth.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/**
 * Computes the SHA-256 payload digest bound to an approval request.
 * Any modification to stepId, tool, targetApp, or arguments invalidates the approval.
 * @param {object} step
 * @returns {string}
 */
export function hashStepPayload(step) {
  const payload = canonicalJson({
    stepId: step.id,
    tool: step.tool,
    targetApp: step.targetApp ?? null,
    args: step.args ?? {},
  });
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * Human-in-the-loop approval store with CSPRNG IDs, payload-hash binding, TTL expiry, and single-use consumption.
 */
export class ApprovalManager {
  /**
   * @param {{ ttlMs?: number, now?: () => number }} [options]
   */
  constructor(options = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_APPROVAL_TTL_MS;
    this.now = options.now ?? (() => Date.now());
    /** @type {Map<string, object>} */
    this.requests = new Map();
  }

  /**
   * Creates a pending approval request bound to the exact SHA-256 hash of `step`.
   * @param {object} step
   * @param {string} reason
   */
  createRequest(step, reason) {
    const id = crypto.randomBytes(16).toString('hex');
    const createdAt = this.now();
    const record = {
      id,
      stepId: step.id,
      tool: step.tool,
      targetApp: step.targetApp ?? null,
      riskTier: step.riskTier,
      summary: step.summary,
      payloadHash: hashStepPayload(step),
      reason,
      status: 'PENDING',
      createdAt,
      expiresAt: createdAt + this.ttlMs,
      approvedBy: null,
      decidedAt: null,
      consumedAt: null,
    };
    this.requests.set(id, record);
    return { ...record };
  }

  /**
   * Approves a pending request only if `expectedPayloadHash` matches the original step payload.
   * @param {string} approvalId
   * @param {string} expectedPayloadHash
   * @param {string} approver
   */
  approve(approvalId, expectedPayloadHash, approver = 'human') {
    const record = this.#getActive(approvalId);
    if (record.status !== 'PENDING') {
      throw new Error(`Approval '${approvalId}' cannot be approved in state '${record.status}'.`);
    }
    if (!hashesEqual(record.payloadHash, expectedPayloadHash)) {
      record.status = 'DENIED';
      record.decidedAt = this.now();
      throw new Error(`Approval '${approvalId}' payload hash mismatch — possible tampering detected.`);
    }
    record.status = 'APPROVED';
    record.approvedBy = String(approver || 'human');
    record.decidedAt = this.now();
    return { ...record };
  }

  /**
   * Denies/cancels a pending or approved request before consumption.
   * @param {string} approvalId
   * @param {string} [approver]
   */
  deny(approvalId, approver = 'human') {
    const record = this.requests.get(approvalId);
    if (!record) throw new Error(`Approval '${approvalId}' not found.`);
    if (record.status === 'CONSUMED') {
      throw new Error(`Approval '${approvalId}' was already consumed.`);
    }
    record.status = 'DENIED';
    record.approvedBy = String(approver || 'human');
    record.decidedAt = this.now();
    return { ...record };
  }

  /**
   * Atomically verifies and consumes an approval for `step`.
   * Fails closed on missing, expired, denied, replayed, or payload-mutated approvals.
   * @param {string} approvalId
   * @param {object} step
   */
  consume(approvalId, step) {
    const record = this.#getActive(approvalId);
    if (record.status !== 'APPROVED') {
      throw new Error(`Approval '${approvalId}' is not APPROVED (status: ${record.status}).`);
    }
    const actualHash = hashStepPayload(step);
    if (!hashesEqual(record.payloadHash, actualHash)) {
      record.status = 'DENIED';
      throw new Error(`Approval '${approvalId}' does not match current step payload hash.`);
    }
    record.status = 'CONSUMED';
    record.consumedAt = this.now();
    return { ...record };
  }

  /** Lists all non-secret approval summaries. */
  list() {
    const now = this.now();
    return Array.from(this.requests.values()).map((r) => ({
      ...r,
      status: r.status === 'PENDING' && now > r.expiresAt ? 'EXPIRED' : r.status,
    }));
  }

  /** @param {string} approvalId */
  #getActive(approvalId) {
    const record = this.requests.get(approvalId);
    if (!record) {
      throw new Error(`Approval '${approvalId}' not found.`);
    }
    if (this.now() > record.expiresAt && record.status !== 'CONSUMED') {
      record.status = 'EXPIRED';
      throw new Error(`Approval '${approvalId}' has expired.`);
    }
    return record;
  }
}

function hashesEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
