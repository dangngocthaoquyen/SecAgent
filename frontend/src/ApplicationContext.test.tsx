import {act, fireEvent, render, screen, waitFor} from '@testing-library/react';
import {expect, it, vi} from 'vitest';
import ApplicationContext from './ApplicationContext';
import {testingApi, type DiscoveryResult} from './testingApi';
import {preset} from './test/targetFixtures';
import {applicationRecord, longApplicationText} from './test/applicationDetailFixtures';

const props = {target: preset, nonce: 'n'.repeat(43), secret: ''};
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(r => { resolve = r; });
  return {promise, resolve};
}

it('hides the form and save action until application detail has loaded', async () => {
  const request = deferred<Awaited<ReturnType<typeof testingApi.getApplicationContext>>>();
  vi.spyOn(testingApi, 'getApplicationContext').mockReturnValue(request.promise);
  const save = vi.spyOn(testingApi, 'saveApplicationContext');
  render(<ApplicationContext {...props} discovery={{advertised_agent: {name: 'Fixture'}} as DiscoveryResult}/>);
  expect(screen.getByRole('status')).toHaveTextContent('Loading application detail');
  expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', {name: 'Save Application Context'})).not.toBeInTheDocument();
  expect(screen.getByRole('button', {name: 'Use discovery'})).toBeDisabled();
  fireEvent.click(screen.getByRole('button', {name: 'Use discovery'}));
  expect(save).not.toHaveBeenCalled();
  await act(async () => request.resolve({context: applicationRecord(), binding_status: 'current'}));
  expect(screen.getByRole('textbox', {name: 'Purpose'})).toHaveValue(longApplicationText);
  expect(screen.getByRole('button', {name: 'Save Application Context'})).toBeEnabled();
  expect(screen.queryByRole('button', {name: /Application context: .*warning/})).not.toBeInTheDocument();
  const disclosure = screen.getByRole('button', {name: 'About Unverified suggestions'});
  expect(disclosure.querySelector('.status-icon-warning')).toBeNull();
  fireEvent.focus(disclosure);
  expect(screen.getByRole('tooltip')).toHaveTextContent('operator confirmation does not verify target behavior');
});

it('distinguishes a failed load from an empty record and retries without allowing a blank save', async () => {
  const get = vi.spyOn(testingApi, 'getApplicationContext')
    .mockRejectedValueOnce(new Error('Workflow API HTTP 503: service unavailable'))
    .mockResolvedValueOnce({context: null, binding_status: 'current'});
  const save = vi.spyOn(testingApi, 'saveApplicationContext');
  render(<ApplicationContext {...props}/>);
  expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503: service unavailable');
  expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
  expect(screen.queryByText(/No application detail saved/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', {name: 'Retry loading'}));
  expect(await screen.findByRole('textbox', {name: 'Purpose'})).toHaveValue('');
  expect(screen.getByText(/No application detail saved/)).toBeVisible();
  expect(get).toHaveBeenCalledTimes(2);
  expect(save).not.toHaveBeenCalled();
});

it('keeps all 18 values and provenance while navigating groups and saves the complete draft', async () => {
  const record = applicationRecord();
  vi.spyOn(testingApi, 'getApplicationContext').mockResolvedValue({context: record, binding_status: 'current'});
  const save = vi.spyOn(testingApi, 'saveApplicationContext').mockImplementation(async draft => ({...record, draft}));
  render(<ApplicationContext {...props}/>);
  await screen.findByRole('textbox', {name: 'Purpose'});
  const tabs = screen.getAllByRole('tab');
  expect(tabs).toHaveLength(6);
  for (const tab of tabs) expect(tab).toBeVisible();
  expect(screen.getAllByRole('textbox', {hidden: true})).toHaveLength(18);
  fireEvent.change(screen.getByRole('textbox', {name: 'Purpose'}), {target: {value: 'Unsaved research purpose'}});
  fireEvent.click(screen.getByRole('tab', {name: 'Authorization and business restrictions'}));
  expect(screen.getByRole('textbox', {name: 'Business rules & restrictions'})).toHaveValue(longApplicationText);
  fireEvent.change(screen.getByRole('textbox', {name: 'Business rules & restrictions'}), {target: {value: 'Unsaved business boundary'}});
  fireEvent.click(screen.getByRole('tab', {name: 'Operational constraints'}));
  expect(screen.getByRole('textbox', {name: 'Available tools'})).toHaveAccessibleDescription('discovered_observed');
  fireEvent.keyDown(screen.getByRole('tab', {name: 'Operational constraints'}), {key: 'End'});
  expect(screen.getByRole('tab', {name: 'Research personas'})).toHaveFocus();
  fireEvent.keyDown(screen.getByRole('tab', {name: 'Research personas'}), {key: 'Home'});
  expect(screen.getByRole('textbox', {name: 'Purpose'})).toHaveValue('Unsaved research purpose');
  expect(screen.getByRole('textbox', {name: 'Features'})).toHaveAccessibleDescription('suggested_unverified');
  expect(save).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', {name: 'Save Application Context'}));
  await waitFor(() => expect(save).toHaveBeenCalledOnce());
  expect(save.mock.calls[0][0]).toEqual({...record.draft, purpose: 'Unsaved research purpose', business_restrictions: 'Unsaved business boundary',
    field_provenance: Object.fromEntries(Object.keys(record.draft).filter(key => !['target_id', 'target_revision', 'field_provenance'].includes(key)).map(key => [key, 'operator_confirmed']))});
  expect(save.mock.calls[0][1]).toBe(record.revision_sha256);
});

it('preserves unsaved input after save failure and prevents editing while the save is pending', async () => {
  const record = applicationRecord();
  const get = vi.spyOn(testingApi, 'getApplicationContext').mockResolvedValue({context: record, binding_status: 'current'});
  const pending = deferred<typeof record>();
  const save = vi.spyOn(testingApi, 'saveApplicationContext').mockRejectedValueOnce(new Error('Revision conflict: reload required')).mockReturnValueOnce(pending.promise);
  render(<ApplicationContext {...props}/>);
  fireEvent.change(await screen.findByRole('textbox', {name: 'Purpose'}), {target: {value: 'Keep this draft'}});
  fireEvent.click(screen.getByRole('button', {name: 'Save Application Context'}));
  expect(await screen.findByRole('alert')).toHaveTextContent('Revision conflict');
  expect(screen.getByRole('textbox', {name: 'Purpose'})).toHaveValue('Keep this draft');
  fireEvent.click(screen.getByRole('button', {name: 'Save Application Context'}));
  expect(screen.getByRole('textbox', {name: 'Purpose'})).toBeDisabled();
  expect(screen.getByRole('button', {name: 'Save Application Context'})).toBeDisabled();
  await act(async () => pending.resolve({...record, draft: save.mock.calls[1][0]}));
  expect(screen.getByRole('textbox', {name: 'Purpose'})).toHaveValue('Keep this draft');
  expect(get).toHaveBeenCalledOnce();
});

it('retains stale, external provider, unverified and non-exhaustive secret warnings', async () => {
  vi.spyOn(testingApi, 'getApplicationContext').mockResolvedValue({context: applicationRecord(), binding_status: 'stale'});
  render(<ApplicationContext {...props}/>);
  await screen.findByRole('textbox', {name: 'Purpose'});
  expect(screen.getByRole('status')).toHaveTextContent('Target changed');
  fireEvent.focus(screen.getByRole('button', {name: 'Application context: 1 warning'}));
  expect(screen.getByRole('region', {name:'Application context: 1 warning'})).toHaveTextContent(/bind it to the current target revision/);
  fireEvent.keyDown(document, {key: 'Escape'});
  expect(screen.getByText('External provider')).toBeVisible();
  expect(screen.getByText('Unverified suggestions')).toBeVisible();
  expect(screen.getByText(/configured external model provider/)).toHaveTextContent(/Server-side screening/);
  expect(screen.getByText(/Discovery suggestions remain unverified/)).toHaveTextContent(/does not verify target behavior/);
  fireEvent.focus(screen.getByRole('button', {name: 'About Operator confirmed'}));
  expect(screen.getByRole('tooltip')).toHaveTextContent(/Context changes before a run/);
  fireEvent.keyDown(document, {key: 'Escape'});
  fireEvent.change(screen.getByRole('textbox', {name: 'Purpose'}), {target: {value: 'password=synthetic-placeholder'}});
  expect(screen.getByRole('alert')).toHaveTextContent(/Possible secret/);
  fireEvent.focus(screen.getByRole('button', {name: 'About Secret screening'}));
  expect(screen.getByRole('tooltip')).toHaveTextContent(/absence of a warning does not prove/);
  expect(screen.getByRole('tooltip')).toHaveTextContent(/API keys, tokens, passwords and private keys/);
  fireEvent.keyDown(document, {key: 'Escape'});
  fireEvent.click(screen.getByRole('tab', {name: 'Authorization and business restrictions'}));
  fireEvent.focus(screen.getByRole('button', {name: 'About Reported field meanings'}));
  expect(screen.getByRole('tooltip')).toHaveTextContent(/success flag alone/);
  expect(screen.getByRole('alert')).toBeVisible();
});

it('ignores a late application detail response for the previous target', async () => {
  const first = deferred<Awaited<ReturnType<typeof testingApi.getApplicationContext>>>();
  const next = {...preset, id: 'next-target'};
  vi.spyOn(testingApi, 'getApplicationContext').mockReturnValueOnce(first.promise).mockResolvedValueOnce({context: applicationRecord(next), binding_status: 'current'});
  const {rerender} = render(<ApplicationContext {...props}/>);
  rerender(<ApplicationContext {...props} target={next}/>);
  await screen.findByRole('textbox', {name: 'Purpose'});
  fireEvent.change(screen.getByRole('textbox', {name: 'Purpose'}), {target: {value: 'Current target draft'}});
  await act(async () => first.resolve({context: applicationRecord(), binding_status: 'stale'}));
  expect(screen.getByRole('textbox', {name: 'Purpose'})).toHaveValue('Current target draft');
  expect(screen.queryByText(/Target settings changed after/)).not.toBeInTheDocument();
});
