import readline from 'node:readline';
import { StreamableHttpMcpClient } from './mcp-client.mjs';
import { PhoneWorkflowOrchestrator } from './orchestrator.mjs';

const PROTOCOL_VERSION = '2025-03-26';

const TOOLS = [
  {
    name: 'workflow_plan',
    description: 'Plan a safe, read-only-first Android workflow with explicit approval checkpoints.',
    inputSchema: {
      type: 'object',
      properties: { goal: { type: 'string' } },
      required: ['goal'],
    },
  },
  {
    name: 'workflow_approve',
    description: 'Approve a pending workflow step bound to its exact SHA-256 payload hash.',
    inputSchema: {
      type: 'object',
      properties: {
        approval_id: { type: 'string' },
        payload_hash: { type: 'string' },
        approver: { type: 'string' },
      },
      required: ['approval_id', 'payload_hash'],
    },
  },
  {
    name: 'workflow_execute',
    description: 'Execute a planned workflow with policy enforcement, idempotency, and postcondition verification.',
    inputSchema: {
      type: 'object',
      properties: {
        plan_id: { type: 'string' },
        caller_id: { type: 'string' },
        dry_run: { type: 'boolean' },
      },
      required: ['plan_id'],
    },
  },
  {
    name: 'workflow_cancel',
    description: 'Cancel an active workflow run immediately.',
    inputSchema: {
      type: 'object',
      properties: { run_id: { type: 'string' } },
      required: ['run_id'],
    },
  },
  {
    name: 'workflow_report',
    description: 'Retrieve the redacted, evidence-backed report for a workflow run.',
    inputSchema: {
      type: 'object',
      properties: { run_id: { type: 'string' } },
      required: ['run_id'],
    },
  },
];

/**
 * Starts a minimal stdio MCP server exposing DroidPilot workflow tools to local coding agents.
 */
export function startStdioMcpServer() {
  const mcpClient =
    process.env.ARC_MCP_TUNNEL_URL && process.env.ARC_MCP_BEARER_TOKEN
      ? new StreamableHttpMcpClient({
          baseUrl: process.env.ARC_MCP_TUNNEL_URL,
          bearerToken: process.env.ARC_MCP_BEARER_TOKEN,
        })
      : null;
  const orchestrator = new PhoneWorkflowOrchestrator({ mcpClient });

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const write = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);

  rl.on('line', async (line) => {
    if (!line.trim()) return;
    let req;
    try {
      req = JSON.parse(line);
    } catch {
      write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }

    const { id, method, params } = req;
    try {
      if (method === 'initialize') {
        write({
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: 'droidpilot-orchestrator', version: '1.14.0-droidpilot.1' },
          },
        });
      } else if (method === 'tools/list') {
        write({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
      } else if (method === 'tools/call') {
        const name = params?.name;
        const args = params?.arguments ?? {};
        let output;
        if (name === 'workflow_plan') output = orchestrator.plan(args.goal);
        else if (name === 'workflow_approve')
          output = orchestrator.approveStep(args.approval_id, args.payload_hash, args.approver ?? 'human');
        else if (name === 'workflow_execute')
          output = await orchestrator.execute(args.plan_id, {
            callerId: args.caller_id ?? 'stdio-agent',
            dryRun: args.dry_run ?? !mcpClient,
          });
        else if (name === 'workflow_cancel') output = { cancelled: orchestrator.cancelRun(args.run_id) };
        else if (name === 'workflow_report') output = orchestrator.getReport(args.run_id);
        else throw new Error(`Unknown tool: ${name}`);

        write({
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(output, null, 2) }], isError: false },
        });
      } else if (method?.startsWith('notifications/')) {
        // Ignore notifications
      } else {
        write({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
      }
    } catch (err) {
      write({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: String(err.message ?? err) }], isError: true },
      });
    }
  });
}
