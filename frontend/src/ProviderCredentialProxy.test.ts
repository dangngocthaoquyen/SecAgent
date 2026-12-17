import type {IncomingMessage, ServerResponse} from 'node:http';
import type {Plugin, ProxyOptions, ViteDevServer} from 'vite';
import {afterEach, beforeEach, expect, it, vi} from 'vitest';

// Test middleware configuration without loading Vite/esbuild into jsdom.
vi.mock('vitest/config', () => ({defineConfig: (config: unknown) => config}));

const route = '/api/testing/provider-credentials';
const token = 'synthetic-local-token-' + 'x'.repeat(32);
type Middleware = (request: IncomingMessage, response: ServerResponse, next: () => void) => void;
let middleware: Middleware;
let proxy: ProxyOptions;

beforeEach(async () => {
  vi.resetModules();
  vi.stubEnv('SECAGENT_LOCAL_PROXY_TOKEN', token);
  vi.stubEnv('SECAGENT_FRONTEND_PORT', '5173');
  vi.stubEnv('SECAGENT_WORKFLOW_PROXY_PORT', '8092');
  const config = (await import('../vite.config')).default;
  const plugin = config.plugins?.[0] as Plugin;
  const configure = plugin.configureServer as (server: ViteDevServer) => void;
  configure({middlewares: {use: (handler: Middleware) => {middleware = handler;}}} as unknown as ViteDevServer);
  proxy = config.server?.proxy?.['/api/testing/'] as ProxyOptions;
});
afterEach(() => vi.unstubAllEnvs());

function request(method: string, origin?: string, url = route, extraHeaders = {}) {
  const req = {method, url, headers: {host: '127.0.0.1:5173', ...(origin ? {origin} : {}), ...extraHeaders}} as IncomingMessage;
  const res = {statusCode: 200, end: vi.fn()} as unknown as ServerResponse;
  const next = vi.fn();
  middleware(req, res, next);
  return {req, res, next};
}

it.each(['GET', 'PUT', 'POST', 'DELETE'])('allows %s and forwards the local operator token', method => {
  const {req, next} = request(method, 'http://127.0.0.1:5173');
  expect(next).toHaveBeenCalledOnce();
  expect(req.headers.origin).toBe('http://127.0.0.1:8092');
  const on = vi.fn();
  proxy.configure?.({on} as unknown as Parameters<NonNullable<ProxyOptions['configure']>>[0], proxy);
  const setHeader = vi.fn();
  on.mock.calls.find(call => call[0] === 'proxyReq')?.[1]({setHeader}, req);
  expect(setHeader).toHaveBeenCalledWith('X-SecAgent-Operator', token);
});

it.each(['PUT', 'POST', 'DELETE'])('rejects %s without Origin', method => {
  const {res, next} = request(method);
  expect(res.statusCode).toBe(405);
  expect(next).not.toHaveBeenCalled();
});

it('rejects cross-origin, spoofed operators, unsupported methods and query parameters', () => {
  for (const result of [
    request('PUT', 'http://other.invalid'),
    request('GET', undefined, route, {'X-SecAgent-Operator': token, 'x-secagent-operator': token}),
    request('PATCH', 'http://127.0.0.1:5173'),
    request('GET', undefined, route + '?value=synthetic'),
  ]) {
    expect(result.res.statusCode).toBeGreaterThanOrEqual(400);
    expect(result.next).not.toHaveBeenCalled();
  }
});
