import crypto from 'node:crypto';
import { RiskTier } from './policy.mjs';

const WORKFLOW_TEMPLATES = Object.freeze([
  {
    id: 'message-triage',
    title: 'Intelligent Message Assistance (Draft-Only)',
    keywords: ['whatsapp', 'slack', 'teams', 'message', 'reply', 'draft', 'gmail', 'email', 'chat'],
    permissions: ['Accessibility Service', 'Screen read + type + open-app'],
    apps: ['com.whatsapp', 'com.google.android.gm', 'com.Slack'],
    buildSteps: (goal) => [
      {
        id: 'step-1-read-inbox',
        tool: 'get_screen_state',
        targetApp: detectAppPackage(goal) ?? 'com.whatsapp',
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Read current messaging inbox / thread list (read-only).',
        expect: { verifyScreen: false },
      },
      {
        id: 'step-2-draft-reply',
        tool: 'type_insert_text',
        targetApp: detectAppPackage(goal) ?? 'com.whatsapp',
        args: { text: '<DRAFT_REPLY_TEXT>' },
        riskTier: RiskTier.DRAFT,
        summary: 'Insert drafted reply into compose field WITHOUT pressing Send.',
        expect: { screenMustChange: true },
      },
      {
        id: 'step-3-confirm-send',
        tool: 'click_node',
        targetApp: detectAppPackage(goal) ?? 'com.whatsapp',
        args: { label: 'Send' },
        riskTier: RiskTier.EXTERNAL_SEND,
        summary: 'External send checkpoint — requires explicit human approval after draft review.',
        expect: { screenMustChange: true },
      },
    ],
  },
  {
    id: 'calendar-conflict-check',
    title: 'Calendar Conflict Check',
    keywords: ['calendar', 'schedule', 'meeting', 'conflict', 'agenda'],
    permissions: ['Accessibility Service'],
    apps: ['com.google.android.calendar'],
    buildSteps: () => [
      {
        id: 'step-cal-open',
        tool: 'open_app',
        targetApp: 'com.google.android.calendar',
        args: { package_name: 'com.google.android.calendar' },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Open Calendar app to review upcoming events.',
        expect: { verifyScreen: false },
      },
      {
        id: 'step-cal-read',
        tool: 'get_screen_state',
        targetApp: 'com.google.android.calendar',
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Read today and upcoming schedule for conflicts (read-only).',
        expect: { verifyScreen: false },
      },
    ],
  },
  {
    id: 'cross-app-research',
    title: 'Cross-App Research & Comparison',
    keywords: ['compare', 'price', 'hotel', 'flight', 'delivery', 'eta', 'research'],
    permissions: ['Accessibility Service'],
    apps: ['multiple (user-approved)'],
    buildSteps: () => [
      {
        id: 'step-res-read',
        tool: 'get_screen_state',
        targetApp: null,
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Extract listings, prices, and ETAs from the active app (read-only).',
        expect: { verifyScreen: false },
      },
      {
        id: 'step-res-scroll',
        tool: 'scroll',
        targetApp: null,
        args: { direction: 'down' },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Scroll to collect additional options for comparison.',
        expect: { verifyScreen: false },
      },
    ],
  },
  {
    id: 'mobile-form-assist',
    title: 'Mobile Form Pre-Fill (Stop Before Submit)',
    keywords: ['form', 'ticket', 'expense', 'booking', 'fill', 'submit'],
    permissions: ['Accessibility Service'],
    apps: ['active target app'],
    buildSteps: () => [
      {
        id: 'step-form-read',
        tool: 'get_screen_state',
        targetApp: null,
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Inspect visible form fields and validation rules (read-only).',
        expect: { verifyScreen: false },
      },
      {
        id: 'step-form-prefill',
        tool: 'type_insert_text',
        targetApp: null,
        args: { text: '<FIELD_VALUE>' },
        riskTier: RiskTier.DRAFT,
        summary: 'Pre-fill form field without submitting.',
        expect: { screenMustChange: true },
      },
      {
        id: 'step-form-submit',
        tool: 'click_node',
        targetApp: null,
        args: { label: 'Submit' },
        riskTier: RiskTier.EXTERNAL_SEND,
        summary: 'Final submit checkpoint — requires explicit human approval.',
        expect: { screenMustChange: true },
      },
    ],
  },
  {
    id: 'daily-briefing',
    title: 'Daily Personal Briefing',
    keywords: ['briefing', 'daily', 'summary', 'prioritized', 'action', 'updates', 'morning'],
    permissions: ['Accessibility Service'],
    apps: ['com.google.android.calendar', 'com.google.android.gm'],
    buildSteps: () => [
      {
        id: 'step-brief-read',
        tool: 'get_screen_state',
        targetApp: null,
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Capture current screen state to collect priority items (read-only).',
        expect: { verifyScreen: false },
      },
    ],
  },
  {
    id: 'mobile-qa-testing',
    title: 'AI-Powered Mobile UI QA',
    keywords: ['test', 'qa', 'bug', 'regression', 'layout', 'screenshot', 'verify'],
    permissions: ['Accessibility Service'],
    apps: ['target app under test'],
    buildSteps: () => [
      {
        id: 'step-qa-capture',
        tool: 'get_screen_state',
        targetApp: null,
        args: { include_screenshot: true, annotate: true },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Capture annotated screenshot and semantic UI tree for regression inspection.',
        expect: { verifyScreen: false },
      },
    ],
  },
  {
    id: 'settings-assist',
    title: 'Phone Settings Assistance',
    keywords: ['setting', 'wifi', 'bluetooth', 'battery', 'storage', 'permission'],
    permissions: ['Accessibility Service'],
    apps: ['com.android.settings'],
    buildSteps: () => [
      {
        id: 'step-set-open',
        tool: 'open_app',
        targetApp: 'com.android.settings',
        args: { package_name: 'com.android.settings' },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Open Android Settings to inspect requested option.',
        expect: { verifyScreen: false },
      },
      {
        id: 'step-set-read',
        tool: 'get_screen_state',
        targetApp: 'com.android.settings',
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Read settings screen and explain options (changes require approval).',
        expect: { verifyScreen: false },
      },
    ],
  },
  {
    id: 'intelligent-cleanup',
    title: 'Intelligent Cleanup (Review Before Delete)',
    keywords: ['clean', 'cleanup', 'unsubscribe', 'mute', 'delete', 'spam', 'newsletter'],
    permissions: ['Accessibility Service'],
    apps: ['active target app'],
    buildSteps: () => [
      {
        id: 'step-clean-scan',
        tool: 'get_screen_state',
        targetApp: null,
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Scan visible items to recommend cleanup candidates (read-only).',
        expect: { verifyScreen: false },
      },
      {
        id: 'step-clean-apply',
        tool: 'click_node',
        targetApp: null,
        args: { label: 'Delete / Unsubscribe' },
        riskTier: RiskTier.DESTRUCTIVE,
        summary: 'Destructive cleanup action — requires explicit human approval per batch.',
        expect: { screenMustChange: true },
      },
    ],
  },
  {
    id: 'desktop-continuity',
    title: 'Desktop-to-Phone Continuity',
    keywords: ['open', 'continue', 'handoff', 'desktop', 'document', 'lookup'],
    permissions: ['Accessibility Service'],
    apps: ['requested app'],
    buildSteps: () => [
      {
        id: 'step-cont-list',
        tool: 'list_apps',
        targetApp: null,
        args: {},
        riskTier: RiskTier.READ_ONLY,
        summary: 'Locate requested application on the phone (read-only).',
        expect: { verifyScreen: false },
      },
      {
        id: 'step-cont-read',
        tool: 'get_screen_state',
        targetApp: null,
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Extract screen information to return to desktop agent.',
        expect: { verifyScreen: false },
      },
    ],
  },
  {
    id: 'knowledge-capture',
    title: 'Mobile Knowledge Capture & Accessibility Help',
    keywords: ['explain', 'accessibility', 'note', 'capture', 'extract', 'guide'],
    permissions: ['Accessibility Service'],
    apps: ['active target app'],
    buildSteps: () => [
      {
        id: 'step-cap-read',
        tool: 'get_screen_state',
        targetApp: null,
        args: { include_screenshot: false },
        riskTier: RiskTier.READ_ONLY,
        summary: 'Read and structure visible UI controls and text (read-only).',
        expect: { verifyScreen: false },
      },
    ],
  },
]);

function detectAppPackage(goal) {
  const lower = goal.toLowerCase();
  if (lower.includes('whatsapp')) return 'com.whatsapp';
  if (lower.includes('gmail') || lower.includes('email')) return 'com.google.android.gm';
  if (lower.includes('slack')) return 'com.Slack';
  if (lower.includes('teams')) return 'com.microsoft.teams';
  return null;
}

/** Lists supported workflow templates (no sensitive data). */
export function listWorkflowTemplates() {
  return WORKFLOW_TEMPLATES.map(({ id, title, permissions, apps }) => ({
    id,
    title,
    permissions,
    apps,
  }));
}

/**
 * Decomposes a natural-language goal into a structured, inspectable execution plan.
 * Always defaults to read-only inspection first and inserts explicit approval gates for mutations.
 * @param {string} goal
 */
export function planWorkflow(goal) {
  const text = String(goal ?? '').trim();
  if (!text) {
    throw new Error('Workflow goal must be a non-empty string.');
  }
  const lower = text.toLowerCase();
  const matched = WORKFLOW_TEMPLATES.filter((tpl) =>
    tpl.keywords.some((kw) => lower.includes(kw)),
  );
  const selected = matched.length > 0 ? matched : [WORKFLOW_TEMPLATES[WORKFLOW_TEMPLATES.length - 1]];

  const steps = [];
  const seenIds = new Set();
  const permissions = new Set();
  const apps = new Set();

  for (const tpl of selected) {
    tpl.permissions.forEach((p) => permissions.add(p));
    tpl.apps.forEach((a) => apps.add(a));
    for (const step of tpl.buildSteps(text)) {
      if (!seenIds.has(step.id)) {
        seenIds.add(step.id);
        steps.push({ ...step, workflow: tpl.id });
      }
    }
  }

  return {
    planId: crypto.randomUUID(),
    goal: text,
    matchedWorkflows: selected.map((t) => ({ id: t.id, title: t.title })),
    requiredPermissions: Array.from(permissions),
    requiredApps: Array.from(apps),
    readOnlyDefault: true,
    steps,
    approvalCheckpoints: steps
      .filter((s) => s.riskTier !== RiskTier.READ_ONLY)
      .map((s) => ({ stepId: s.id, riskTier: s.riskTier, summary: s.summary })),
  };
}
