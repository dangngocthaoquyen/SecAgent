import {afterEach, expect, it, vi} from 'vitest';
import {testingApi} from './testingApi';

const metadata = {credential_available: true, generation: 'a'.repeat(32), updated_at: '2026-12-17T00:00:00+00:00'};
const key = 'synthetic-provider-key';
afterEach(() => vi.unstubAllGlobals());

it('uses bounded status-only endpoint with operator and nonce headers for get, put and delete', async () => {
  const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(new Response(JSON.stringify({workflow_schema_version: '1.0.0', credential: metadata}))));
  vi.stubGlobal('fetch', fetchMock);
  const storage = vi.spyOn(Storage.prototype, 'setItem');
  expect(await testingApi.getProviderCredentialStatus('operator', 'nonce')).toEqual(metadata);
  expect(await testingApi.setProviderCredential(key, 'operator', 'nonce')).toEqual(metadata);
  await testingApi.clearProviderCredential('operator', 'nonce');
  expect(fetchMock.mock.calls.map(call => call[1].method)).toEqual(['GET', 'PUT', 'DELETE']);
  for (const [url, options] of fetchMock.mock.calls) {
    expect(url).toBe('/api/testing/provider-credentials');
    expect(options).toMatchObject({credentials: 'omit', cache: 'no-store', headers: {'X-SecAgent-Operator': 'operator', 'X-SecAgent-Validation': 'nonce'}});
    expect(url).not.toContain(key);
  }
  expect(fetchMock.mock.calls[0][1].body).toBeUndefined();
  expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual({provider: 'deepseek', value: key});
  expect(JSON.parse(fetchMock.mock.calls[2][1].body)).toEqual({provider: 'deepseek'});
  expect(storage).not.toHaveBeenCalled();
});

it.each(['http', 'transport', 'contract', 'malformed'] as const)('never propagates secrets from %s errors', async kind => {
  const fetchMock = vi.fn().mockImplementation(() => {
    if (kind === 'transport') return Promise.reject(Error(key));
    const body = kind === 'http' ? {error: {message: key}}
      : {workflow_schema_version: '1.0.0', credential: {...metadata, secret: key}};
    return Promise.resolve(new Response(kind === 'malformed' ? key : JSON.stringify(body), {status: kind === 'http' ? 400 : 200}));
  });
  vi.stubGlobal('fetch', fetchMock);
  await expect(testingApi.setProviderCredential(key, 'operator', 'nonce')).rejects.toThrow(
    'Provider credential request failed. Check operator access and try again.');
});

it('forwards cancellation to the request without echoing the abort reason', async () => {
  const controller = new AbortController();
  controller.abort(key);
  const fetchMock = vi.fn().mockRejectedValue(Error(key));
  vi.stubGlobal('fetch', fetchMock);
  await expect(testingApi.getProviderCredentialStatus('operator', 'nonce', controller.signal)).rejects.toThrow('Provider credential request failed.');
  expect(fetchMock.mock.calls[0][1].signal.aborted).toBe(true);
});
