import fs from 'node:fs';
import path from 'node:path';

const REDACTION_PATTERNS = Object.freeze([
  // Bearer tokens & JWTs
  { re: /Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, replacement: 'Bearer <REDACTED_TOKEN>' },
  { re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, replacement: '<REDACTED_JWT>' },
  // UUID tokens
  { re: /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, replacement: '<REDACTED_UUID>' },
  // Arc-tunnel URLs
  { re: /https?:\/\/[a-z0-9-]+\.d\.arc-tunnel\.io[^\s"']*/gi, replacement: '<REDACTED_TUNNEL_URL>' },
  // API keys / long secret prefixes
  { re: /\b(?:sk|pk|ghp|gho|xoxb|xoxp|AIza)[A-Za-z0-9_-]{16,}\b/g, replacement: '<REDACTED_API_KEY>' },
  // OTP codes near keywords
  { re: /\b(otp|code|pin|passcode|verification)\s*[:=-]?\s*(\d{4,8})\b/gi, replacement: '$1: <REDACTED_OTP>' },
  // Emails
  { re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: '<REDACTED_EMAIL>' },
  // Phone numbers (international or 10+ digit sequences)
  { re: /(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{3,4}[\s.-]\d{3,4}(?:[\s.-]\d{2,4})?(?!\w)/g, replacement: '<REDACTED_PHONE>' },
]);

const SENSITIVE_KEY_RE = /^(authorization|bearer|token|secret|password|passwd|otp|pin|api[-_]?key|tunnelurl|cookie)$/i;

/**
 * Redacts credentials, tokens, OTPs, emails, phone numbers, and tunnel URLs from text.
 * @param {string} input
 * @returns {string}
 */
export function redactText(input) {
  let out = String(input ?? '');
  for (const { re, replacement } of REDACTION_PATTERNS) {
    out = out.replace(re, replacement);
  }
  return out;
}

/**
 * Recursively redacts sensitive keys and string values before logging or persistence.
 * @param {unknown} value
 * @returns {unknown}
 */
export function redactObject(value) {
  if (typeof value === 'string') return redactText(value);
  if (Array.isArray(value)) return value.map(redactObject);
  if (value !== null && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SENSITIVE_KEY_RE.test(k) ? '<REDACTED>' : redactObject(v);
    }
    return out;
  }
  return value;
}

/**
 * Structured, redacted audit timeline (in-memory + optional append-only JSONL file).
 */
export class AuditLogger {
  /** @param {{ filePath?: string | null, now?: () => string }} [options] */
  constructor(options = {}) {
    this.filePath = options.filePath ?? null;
    this.now = options.now ?? (() => new Date().toISOString());
    /** @type {object[]} */
    this.entries = [];
  }

  /**
   * Records a redacted audit event.
   * @param {string} event
   * @param {object} [details]
   */
  record(event, details = {}) {
    const entry = {
      timestamp: this.now(),
      event: String(event),
      details: redactObject(details),
    };
    this.entries.push(entry);
    if (this.filePath) {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, 'utf8');
    }
    return entry;
  }

  /** Returns a copy of the redacted timeline. */
  timeline() {
    return this.entries.map((e) => ({ ...e }));
  }

  /**
   * Builds a human-readable, evidence-backed execution report.
   * @param {{ runId: string, goal: string, status: string, steps: object[] }} summary
   */
  buildReport(summary) {
    const counts = {
      VERIFIED: 0,
      UNVERIFIED: 0,
      STALE_UI: 0,
      AWAITING_APPROVAL: 0,
      BLOCKED: 0,
      FAILED: 0,
      CANCELLED: 0,
      DUPLICATE_SKIPPED: 0,
    };
    for (const step of summary.steps) {
      counts[step.status] = (counts[step.status] ?? 0) + 1;
    }
    return {
      runId: summary.runId,
      goal: redactText(summary.goal),
      status: summary.status,
      counts,
      steps: summary.steps.map((s) => redactObject(s)),
      auditEvents: this.entries.length,
      generatedAt: this.now(),
    };
  }
}
