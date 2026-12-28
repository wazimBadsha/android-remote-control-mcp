import { RiskTier } from './policy.mjs';

const DEFAULT_PROTOCOL_VERSION = '2025-03-26';
const DEFAULT_TIMEOUT_MS = 20_000;
const MAX_READ_RETRIES = 2;

/**
 * Normalizes a tunnel or local base URL to `<base>/mcp`.
 * @param {string} baseUrl
 */
export function normalizeMcpEndpoint(baseUrl) {
  const trimmed = String(baseUrl ?? '').trim().replace(/\/+$/, '');
  if (!trimmed) throw new Error('MCP endpoint URL is required.');
  const parsed = new URL(trimmed);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported MCP URL scheme: ${parsed.protocol}`);
  }
  return parsed.pathname.endsWith('/mcp') ? parsed.toString() : `${trimmed}/mcp`;
}

/**
 * Parses either a direct JSON-RPC response or a Streamable HTTP SSE (`data: {...}`) body.
 * @param {string} bodyText
 * @param {string} contentType
 */
export function parseMcpResponseBody(bodyText, contentType = '') {
  const text = String(bodyText ?? '').trim();
  if (!text) return null;
  if (contentType.includes('text/event-stream') || text.startsWith('event:') || text.startsWith('data:')) {
    const dataLines = text
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trim())
      .filter(Boolean);
    for (let i = dataLines.length - 1; i >= 0; i--) {
      const candidate = JSON.parse(dataLines[i]);
      if (candidate && ('result' in candidate || 'error' in candidate)) {
        return candidate;
      }
    }
    throw new Error('SSE stream contained no JSON-RPC result or error frame.');
  }
  return JSON.parse(text);
}

/**
 * Minimal, zero-dependency Streamable HTTP MCP client (`2025-03-26`).
 * Enforces bounded retries on READ_ONLY calls ONLY; mutating calls strictly execute at most once.
 * Never logs Authorization headers, Bearer tokens, or full tunnel URLs.
 */
export class StreamableHttpMcpClient {
  /**
   * @param {{
   *   baseUrl: string,
   *   bearerToken?: string,
   *   timeoutMs?: number,
   *   fetchImpl?: typeof fetch,
   *   protocolVersion?: string,
   * }} options
   */
  constructor(options) {
    this.endpoint = normalizeMcpEndpoint(options.baseUrl);
    this.bearerToken = options.bearerToken ?? '';
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.protocolVersion = options.protocolVersion ?? DEFAULT_PROTOCOL_VERSION;
    this.nextId = 1;
  }

  /**
   * Performs JSON-RPC `initialize` handshake.
   * @param {AbortSignal} [signal]
   */
  async initialize(signal) {
    return this.request(
      'initialize',
      {
        protocolVersion: this.protocolVersion,
        capabilities: {},
        clientInfo: { name: 'droidpilot-orchestrator', version: '1.14.0-droidpilot.1' },
      },
      { readOnly: true, signal },
    );
  }

  /**
   * Lists enabled MCP tools on the Android server.
   * @param {AbortSignal} [signal]
   */
  async listTools(signal) {
    return this.request('tools/list', {}, { readOnly: true, signal });
  }

  /**
   * Invokes a tool with strict retry limits based on risk tier.
   * @param {string} toolName
   * @param {object} args
   * @param {{ riskTier?: string, signal?: AbortSignal }} [options]
   */
  async callTool(toolName, args = {}, options = {}) {
    const readOnly = options.riskTier === RiskTier.READ_ONLY;
    const response = await this.request(
      'tools/call',
      { name: toolName, arguments: args },
      { readOnly, signal: options.signal },
    );
    const content = Array.isArray(response?.content) ? response.content : [];
    const text = content
      .filter((c) => c && c.type === 'text' && typeof c.text === 'string')
      .map((c) => c.text)
      .join('\n');
    return {
      isError: Boolean(response?.isError),
      text,
      content,
    };
  }

  /**
   * Executes a single JSON-RPC 2.0 POST call. Only `readOnly: true` may retry transient failures.
   * @param {string} method
   * @param {object} params
   * @param {{ readOnly?: boolean, signal?: AbortSignal }} [options]
   */
  async request(method, params, options = {}) {
    const maxAttempts = options.readOnly ? 1 + MAX_READ_RETRIES : 1;
    let lastError = null;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      if (options.signal?.aborted) {
        throw new Error(`MCP request '${method}' cancelled.`);
      }
      const id = this.nextId++;
      const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params });
      const headers = {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      };
      if (this.bearerToken) {
        headers.Authorization = `Bearer ${this.bearerToken}`;
      }

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(new Error('timeout')), this.timeoutMs);
      const onExternalAbort = () => controller.abort(options.signal.reason);
      options.signal?.addEventListener('abort', onExternalAbort, { once: true });

      try {
        const res = await this.fetchImpl(this.endpoint, {
          method: 'POST',
          headers,
          body: payload,
          signal: controller.signal,
        });
        if (!res.ok) {
          const retryable = res.status >= 500 || res.status === 429;
          const err = new Error(`MCP HTTP ${res.status} for '${method}'`);
          if (!options.readOnly || !retryable || attempt === maxAttempts) throw err;
          lastError = err;
          continue;
        }
        const bodyText = await res.text();
        const rpc = parseMcpResponseBody(bodyText, res.headers.get('content-type') ?? '');
        if (!rpc) throw new Error(`Empty MCP response for '${method}'.`);
        if (rpc.error) {
          throw new Error(`MCP JSON-RPC error ${rpc.error.code}: ${rpc.error.message}`);
        }
        return rpc.result;
      } catch (err) {
        lastError = err;
        if (options.signal?.aborted || !options.readOnly || attempt === maxAttempts) {
          throw err;
        }
      } finally {
        clearTimeout(timeout);
        options.signal?.removeEventListener('abort', onExternalAbort);
      }
    }

    throw lastError ?? new Error(`MCP request '${method}' failed.`);
  }
}
