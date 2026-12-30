#!/usr/bin/env node
import { StreamableHttpMcpClient } from './mcp-client.mjs';
import { startStdioMcpServer } from './mcp-server.mjs';
import { PhoneWorkflowOrchestrator } from './orchestrator.mjs';
import { listWorkflowTemplates } from './planner.mjs';

const [, , command, ...rest] = process.argv;

async function main() {
  switch (command) {
    case 'plan': {
      const goal = rest.join(' ').trim();
      if (!goal) {
        console.error('Usage: node orchestrator/src/cli.mjs plan "<natural language goal>"');
        process.exit(1);
      }
      const orchestrator = new PhoneWorkflowOrchestrator();
      console.log(JSON.stringify(orchestrator.plan(goal), null, 2));
      break;
    }
    case 'workflows': {
      console.log(JSON.stringify(listWorkflowTemplates(), null, 2));
      break;
    }
    case 'mcp-health': {
      const baseUrl = process.env.ARC_MCP_TUNNEL_URL;
      const bearerToken = process.env.ARC_MCP_BEARER_TOKEN;
      if (!baseUrl || !bearerToken) {
        console.error('Set ARC_MCP_TUNNEL_URL and ARC_MCP_BEARER_TOKEN environment variables.');
        process.exit(1);
      }
      const client = new StreamableHttpMcpClient({ baseUrl, bearerToken });
      const info = await client.initialize();
      console.log(JSON.stringify({ ok: true, serverInfo: info.serverInfo, protocolVersion: info.protocolVersion }, null, 2));
      break;
    }
    case 'mcp-stdio': {
      startStdioMcpServer();
      break;
    }
    default: {
      console.error('Commands: plan "<goal>" | workflows | mcp-health | mcp-stdio');
      process.exit(1);
    }
  }
}

main().catch((err) => {
  console.error(`ERROR: ${err.message}`);
  process.exit(1);
});
