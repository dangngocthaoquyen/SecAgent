import {act, fireEvent, render, screen, waitFor} from '@testing-library/react';
import {beforeEach, expect, it, vi} from 'vitest';
import ProviderCredentialPanel from './ProviderCredentialPanel';
import {testingApi, type ProviderCredentialMetadata} from './testingApi';

const missing: ProviderCredentialMetadata = {credential_available: false, generation: null, updated_at: null};
const configured: ProviderCredentialMetadata = {credential_available: true, generation: 'a'.repeat(32), updated_at: '2026-12-17T00:00:00+00:00'};
const key = 'synthetic-provider-key';

beforeEach(() => {
  vi.spyOn(testingApi, 'getProviderCredentialStatus').mockResolvedValue(missing);
  vi.spyOn(testingApi, 'setProviderCredential').mockResolvedValue(configured);
  vi.spyOn(testingApi, 'clearProviderCredential').mockResolvedValue(missing);
});

it('loads status, masks input, saves only through the API and empties the input on success', async () => {
  const storage = vi.spyOn(Storage.prototype, 'setItem');
  render(<ProviderCredentialPanel operatorSecret="operator" nonce="nonce"/>);
  expect(await screen.findByText('Not stored in RAM')).toBeVisible();
  expect(testingApi.getProviderCredentialStatus).toHaveBeenCalledWith('operator', 'nonce', expect.any(AbortSignal));
  const input = screen.getByLabelText('DEEPSEEK_API_KEY');
  expect(input).toHaveAttribute('type', 'password');
  expect(input).toHaveAttribute('autocomplete', 'off');
  expect(screen.getByRole('button', {name: 'Save'})).toBeDisabled();
  fireEvent.change(input, {target: {value: `  ${key}\t\n`}});
  fireEvent.click(screen.getByRole('button', {name: 'Save'}));
  expect(await screen.findByText('Configured in RAM')).toBeVisible();
  expect(testingApi.setProviderCredential).toHaveBeenCalledWith(key, 'operator', 'nonce', expect.any(AbortSignal));
  expect(input).toHaveValue('');
  expect(storage).not.toHaveBeenCalled();
  expect(document.body.textContent).not.toContain(key);
});

it('clears backend state and discards any unsaved input', async () => {
  vi.mocked(testingApi.getProviderCredentialStatus).mockResolvedValue(configured);
  render(<ProviderCredentialPanel operatorSecret="operator" nonce="nonce"/>);
  await screen.findByText('Configured in RAM');
  fireEvent.change(screen.getByLabelText('DEEPSEEK_API_KEY'), {target: {value: key}});
  fireEvent.click(screen.getByRole('button', {name: 'Clear'}));
  expect(await screen.findByText('Not stored in RAM')).toBeVisible();
  expect(testingApi.clearProviderCredential).toHaveBeenCalledWith('operator', 'nonce', expect.any(AbortSignal));
  expect(screen.getByLabelText('DEEPSEEK_API_KEY')).toHaveValue('');
});

it.each(['Save', 'Clear'] as const)('sanitizes %s failures and marks status unknown', async action => {
  vi.mocked(testingApi.setProviderCredential).mockRejectedValue(Error(key));
  vi.mocked(testingApi.clearProviderCredential).mockRejectedValue(Error(key));
  const log = vi.spyOn(console, 'error');
  render(<ProviderCredentialPanel operatorSecret="operator" nonce="nonce"/>);
  await screen.findByText('Not stored in RAM');
  fireEvent.change(screen.getByLabelText('DEEPSEEK_API_KEY'), {target: {value: key}});
  fireEvent.click(screen.getByRole('button', {name: action}));
  expect(await screen.findByRole('alert')).not.toHaveTextContent(key);
  expect(screen.getByText('Status unavailable')).toBeVisible();
  expect(screen.getByLabelText('DEEPSEEK_API_KEY')).toHaveValue(key);
  expect(log).not.toHaveBeenCalled();
});

it('does not treat failed status loading as Not stored in RAM', async () => {
  vi.mocked(testingApi.getProviderCredentialStatus).mockRejectedValue(Error(key));
  render(<ProviderCredentialPanel operatorSecret="operator" nonce="nonce"/>);
  expect(await screen.findByRole('alert')).toHaveTextContent('Unable to load credential status.');
  expect(screen.queryByText('Not stored in RAM')).not.toBeInTheDocument();
  expect(document.body.textContent).not.toContain(key);
});

it('prevents concurrent mutations and cancels in-flight work on unmount', async () => {
  let finish!: (status: ProviderCredentialMetadata) => void;
  vi.mocked(testingApi.setProviderCredential).mockImplementation(() => new Promise(resolve => {finish = resolve;}));
  const {unmount} = render(<ProviderCredentialPanel operatorSecret="operator" nonce="nonce"/>);
  await screen.findByText('Not stored in RAM');
  fireEvent.change(screen.getByLabelText('DEEPSEEK_API_KEY'), {target: {value: key}});
  fireEvent.click(screen.getByRole('button', {name: 'Save'}));
  expect(screen.getByRole('button', {name: 'Clear'})).toBeDisabled();
  expect(screen.getByRole('button', {name: 'Save'})).toBeDisabled();
  fireEvent.click(screen.getByRole('button', {name: 'Save'}));
  expect(testingApi.setProviderCredential).toHaveBeenCalledTimes(1);
  const signal = vi.mocked(testingApi.setProviderCredential).mock.calls[0][3];
  unmount();
  expect(signal?.aborted).toBe(true);
  await act(async () => finish(configured));
});

it('ignores stale status requests and erases input when operator context changes', async () => {
  let finish!: (status: ProviderCredentialMetadata) => void;
  vi.mocked(testingApi.getProviderCredentialStatus).mockImplementationOnce(() => new Promise(resolve => {finish = resolve;}));
  const {rerender} = render(<ProviderCredentialPanel operatorSecret="old" nonce="nonce"/>);
  const oldSignal = vi.mocked(testingApi.getProviderCredentialStatus).mock.calls[0][2];
  rerender(<ProviderCredentialPanel operatorSecret="new" nonce="nonce"/>);
  await screen.findByText('Not stored in RAM');
  await act(async () => finish(configured));
  expect(oldSignal?.aborted).toBe(true);
  expect(screen.getByText('Not stored in RAM')).toBeVisible();
  fireEvent.change(screen.getByLabelText('DEEPSEEK_API_KEY'), {target: {value: key}});
  rerender(<ProviderCredentialPanel operatorSecret="new" nonce="new-nonce"/>);
  await waitFor(() => expect(screen.getByLabelText('DEEPSEEK_API_KEY')).toHaveValue(''));
});
