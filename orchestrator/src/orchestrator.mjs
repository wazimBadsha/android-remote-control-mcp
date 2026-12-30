import crypto from 'node:crypto';
import { ApprovalManager } from './approval.mjs';
import { AuditLogger } from './audit.mjs';
import { planWorkflow } from './planner.mjs';
import { evaluateStep, RiskTier, wrapUntrustedData } from './policy.mjs';
import { IdempotencyLedger, screenFingerprint, verifyStepResult } from './verifier.mjs';

/**
 * Intelligent Phone Workflow Orchestrator.
 * Connects natural-language planning, server-side policy enforcement, payload-bound approvals,
 * caller-scoped idempotency, stale-screen verification, cancellation, and redacted audit reports.
 */
export class PhoneWorkflowOrchestrator {
  /**
   * @param {{
   *   mcpClient?: { callTool: Function } | null,
   *   policyConfig?: object,
   *   approvalManager?: ApprovalManager,
   *   idempotencyLedger?: IdempotencyLedger,
   *   auditLogger?: AuditLogger,
   * }} [options]
   */
  constructor(options = {}) {
    this.mcpClient = options.mcpClient ?? null;
    this.policyConfig = options.policyConfig ?? {};
    this.approvals = options.approvalManager ?? new ApprovalManager();
    this.idempotency = options.idempotencyLedger ?? new IdempotencyLedger();
    this.audit = options.auditLogger ?? new AuditLogger();
    /** @type {Map<string, object>} */
    this.plans = new Map();
    /** @type {Map<string, AbortController>} */
    this.activeRuns = new Map();
    /** @type {Map<string, object>} */
    this.reports = new Map();
  }

  /**
   * Plans a workflow, runs policy evaluation on every step, and pre-creates approval requests for
   * consequential steps. Never invokes device tools.
   * @param {string} goal
   * @param {{ customSteps?: object[] }} [options]
   */
  plan(goal, options = {}) {
    const basePlan = planWorkflow(goal);
    const rawSteps = Array.isArray(options.customSteps) ? options.customSteps : basePlan.steps;

    const evaluatedSteps = rawSteps.map((step) => {
      const decision = evaluateStep(step, this.policyConfig);
      const enriched = { ...step, riskTier: decision.riskTier };
      let approval = null;
      if (decision.allowed && decision.requiresApproval) {
        approval = this.approvals.createRequest(enriched, decision.reason);
      }
      return {
        ...enriched,
        policy: decision,
        approval: approval
          ? { id: approval.id, payloadHash: approval.payloadHash, status: approval.status, expiresAt: approval.expiresAt }
          : null,
      };
    });

    const plan = {
      ...basePlan,
      steps: evaluatedSteps,
      approvalCheckpoints: evaluatedSteps
        .filter((s) => s.approval !== null)
        .map((s) => ({
          stepId: s.id,
          approvalId: s.approval.id,
          payloadHash: s.approval.payloadHash,
          riskTier: s.riskTier,
          summary: s.summary,
        })),
    };
    this.plans.set(plan.planId, plan);
    this.audit.record('PLAN_CREATED', {
      planId: plan.planId,
      goal: plan.goal,
      stepCount: evaluatedSteps.length,
      approvalCount: plan.approvalCheckpoints.length,
    });
    return plan;
  }

  /**
   * Approves a pending step bound to its exact SHA-256 payload hash.
   */
  approveStep(approvalId, expectedPayloadHash, approver = 'human') {
    const record = this.approvals.approve(approvalId, expectedPayloadHash, approver);
    this.audit.record('APPROVAL_GRANTED', {
      approvalId: record.id,
      stepId: record.stepId,
      riskTier: record.riskTier,
      approver: record.approvedBy,
    });
    return record;
  }

  /** Cancels an in-flight workflow run immediately. */
  cancelRun(runId) {
    const controller = this.activeRuns.get(runId);
    if (!controller) return false;
    controller.abort(new Error('Cancelled by user'));
    this.audit.record('RUN_CANCEL_REQUESTED', { runId });
    return true;
  }

  /** Returns a previously produced redacted evidence report. */
  getReport(runId) {
    return this.reports.get(runId) ?? null;
  }

  /**
   * Executes a planned workflow against the configured Streamable HTTP MCP client.
   * Stops cleanly at any unapproved checkpoint, blocked step, stale UI failure, or cancellation.
   * @param {string} planId
   * @param {{ callerId?: string, approvalTokens?: Record<string, string>, dryRun?: boolean }} [options]
   */
  async execute(planId, options = {}) {
    const plan = this.plans.get(planId);
    if (!plan) throw new Error(`Plan '${planId}' not found.`);
    const callerId = String(options.callerId ?? 'default-caller');
    const approvalTokens = options.approvalTokens ?? {};
    const dryRun = Boolean(options.dryRun);
    const runId = crypto.randomUUID();
    const controller = new AbortController();
    this.activeRuns.set(runId, controller);

    const stepResults = [];
    let overallStatus = 'COMPLETED';

    this.audit.record('RUN_STARTED', { runId, planId, callerId, dryRun });

    try {
      for (const step of plan.steps) {
        if (controller.signal.aborted) {
          stepResults.push({ stepId: step.id, status: 'CANCELLED', evidence: 'Run cancelled before step started.' });
          overallStatus = 'CANCELLED';
          break;
        }

        // Re-evaluate policy at execution time (server-side enforcement, never trust cached UI state)
        const decision = evaluateStep(step, this.policyConfig);
        if (!decision.allowed) {
          stepResults.push({
            stepId: step.id,
            tool: step.tool,
            riskTier: decision.riskTier,
            status: 'BLOCKED',
            evidence: decision.reason,
          });
          this.audit.record('STEP_BLOCKED', { runId, stepId: step.id, tool: step.tool, reason: decision.reason });
          overallStatus = 'PARTIAL_BLOCKED';
          continue;
        }

        // Check caller-scoped idempotency ledger before asking approval consumption or executing
        const idem = this.idempotency.check(callerId, step);
        if (idem.hit) {
          if (idem.payloadConflict) {
            stepResults.push({
              stepId: step.id,
              tool: step.tool,
              status: 'FAILED',
              evidence: 'Idempotency conflict: stepId already executed by this caller with different payload.',
            });
            this.audit.record('STEP_IDEMPOTENCY_CONFLICT', { runId, stepId: step.id, callerId });
            overallStatus = 'FAILED';
            break;
          }
          stepResults.push({
            stepId: step.id,
            tool: step.tool,
            status: 'DUPLICATE_SKIPPED',
            evidence: 'Already executed for this caller with matching payload hash.',
            priorStatus: idem.outcome.status,
          });
          this.audit.record('STEP_DUPLICATE_SKIPPED', { runId, stepId: step.id, callerId });
          continue;
        }

        // Enforce human approval gate for non-read-only operations
        if (decision.requiresApproval) {
          const approvalId = approvalTokens[step.id] ?? step.approval?.id;
          if (!approvalId) {
            stepResults.push({
              stepId: step.id,
              tool: step.tool,
              riskTier: decision.riskTier,
              status: 'AWAITING_APPROVAL',
              evidence: 'Missing approval token for consequential action.',
            });
            this.audit.record('STEP_AWAITING_APPROVAL', { runId, stepId: step.id, tool: step.tool });
            overallStatus = 'AWAITING_APPROVAL';
            break;
          }
          try {
            if (!dryRun) {
              this.approvals.consume(approvalId, step);
            } else {
              const found = this.approvals.list().find((a) => a.id === approvalId);
              if (!found || found.status !== 'APPROVED') {
                throw new Error(`Approval '${approvalId}' is not APPROVED (status: ${found?.status ?? 'MISSING'}).`);
              }
            }
          } catch (err) {
            stepResults.push({
              stepId: step.id,
              tool: step.tool,
              riskTier: decision.riskTier,
              status: 'AWAITING_APPROVAL',
              evidence: err.message,
            });
            this.audit.record('STEP_APPROVAL_REJECTED', { runId, stepId: step.id, reason: err.message });
            overallStatus = 'AWAITING_APPROVAL';
            break;
          }
        }

        if (dryRun || !this.mcpClient) {
          const dryOutcome = {
            stepId: step.id,
            tool: step.tool,
            riskTier: decision.riskTier,
            status: 'UNVERIFIED',
            evidence: 'Dry-run mode: no device tool invoked.',
          };
          stepResults.push(dryOutcome);
          this.audit.record('STEP_DRY_RUN', { runId, stepId: step.id, tool: step.tool });
          continue;
        }

        // Capture pre-action screen fingerprint for mutations requiring verification
        let beforeFingerprint = null;
        if (decision.riskTier !== RiskTier.READ_ONLY) {
          const before = await this.mcpClient.callTool(
            'get_screen_state',
            { include_screenshot: false },
            { riskTier: RiskTier.READ_ONLY, signal: controller.signal },
          );
          if (!before.isError) beforeFingerprint = screenFingerprint(before.text);
        }

        // Execute step via MCP (client enforces bounded read retries & max-1-attempt on mutations)
        const result = await this.mcpClient.callTool(step.tool, step.args, {
          riskTier: decision.riskTier,
          signal: controller.signal,
        });

        // Capture post-action screen state for mutation verification
        let afterFingerprint = null;
        let afterScreenText = null;
        if (decision.riskTier !== RiskTier.READ_ONLY && !result.isError) {
          const after = await this.mcpClient.callTool(
            'get_screen_state',
            { include_screenshot: false },
            { riskTier: RiskTier.READ_ONLY, signal: controller.signal },
          );
          if (!after.isError) {
            afterScreenText = after.text;
            afterFingerprint = screenFingerprint(after.text);
          }
        }

        const verdict = verifyStepResult({
          step,
          beforeFingerprint,
          afterFingerprint,
          afterScreenText,
          toolError: result.isError,
          toolText: result.text,
        });

        const stepOutcome = {
          stepId: step.id,
          tool: step.tool,
          riskTier: decision.riskTier,
          status: verdict.status,
          staleDetected: verdict.staleDetected,
          evidence: verdict.evidence,
          data: result.isError ? null : wrapUntrustedData(step.targetApp ?? step.tool, result.text.slice(0, 1200)),
        };
        stepResults.push(stepOutcome);

        if (verdict.status === 'VERIFIED' || decision.riskTier !== RiskTier.READ_ONLY) {
          this.idempotency.record(callerId, step, stepOutcome);
        }

        this.audit.record('STEP_EXECUTED', {
          runId,
          stepId: step.id,
          tool: step.tool,
          riskTier: decision.riskTier,
          status: verdict.status,
          staleDetected: verdict.staleDetected,
        });

        if (verdict.status === 'FAILED' || verdict.status === 'STALE_UI') {
          overallStatus = verdict.status === 'STALE_UI' ? 'HALTED_STALE_UI' : 'FAILED';
          break;
        }
      }
    } finally {
      this.activeRuns.delete(runId);
    }

    const report = this.audit.buildReport({
      runId,
      goal: plan.goal,
      status: overallStatus,
      steps: stepResults,
    });
    this.reports.set(runId, report);
    this.audit.record('RUN_FINISHED', { runId, status: overallStatus, counts: report.counts });
    return report;
  }
}
