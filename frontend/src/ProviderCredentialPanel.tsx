import {useEffect, useId, useRef, useState} from 'react';
import {testingApi, type ProviderCredentialMetadata} from './testingApi';

type Props = {operatorSecret: string; nonce: string; onStatusChange?: () => void};

/** RAM credential administration with an optional status refresh callback. */
export default function ProviderCredentialPanel({operatorSecret, nonce, onStatusChange}: Props) {
  const inputId = useId();
  const [value, setValue] = useState('');
  const [metadata, setMetadata] = useState<ProviderCredentialMetadata|null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  const lifetime = useRef<AbortController|null>(null);
  const pending = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pending.current = true;
    setValue('');
    setMetadata(null);
    setError('');
    setBusy(true);
    testingApi.getProviderCredentialStatus(operatorSecret, nonce, controller.signal)
      .then(status => {if (!controller.signal.aborted) setMetadata(status);})
      .catch(() => {if (!controller.signal.aborted) setError('Unable to load credential status.');})
      .finally(() => {
        if (!controller.signal.aborted) {pending.current = false; setBusy(false);}
      });
    return () => controller.abort();
  }, [operatorSecret, nonce]);

  async function update(clear: boolean) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError('');
    try {
      const trimmed = value.trim();
      if (!clear && !trimmed) return;
      const status = clear
        ? await testingApi.clearProviderCredential(operatorSecret, nonce, signal)
        : await testingApi.setProviderCredential(trimmed, operatorSecret, nonce, signal);
      if (!signal.aborted) {setValue(''); setMetadata(status); onStatusChange?.();}
    } catch {
      if (!signal.aborted) {
        setMetadata(null);
        setError(clear ? 'Unable to clear credential. Check access and try again.'
          : 'Unable to save credential. Check access and try again.');
      }
    } finally {
      if (!signal.aborted) {pending.current = false; setBusy(false);}
    }
  }

  return <section aria-label="Provider credential" aria-busy={busy}>
    <h2>DeepSeek API key</h2>
    <p>Stored in backend RAM until cleared or the backend restarts. A server environment key may still be active if configured.</p>
    <span role="status" className="badge">{metadata
      ? metadata.credential_available ? 'Configured in RAM' : 'Not stored in RAM'
      : busy ? 'Checking status…' : 'Status unavailable'}</span>
    <div>
      <label htmlFor={inputId}>DEEPSEEK_API_KEY</label>
      <input id={inputId} type="password" autoComplete="off" spellCheck={false}
        maxLength={4096} value={value} disabled={busy}
        onChange={event => setValue(event.target.value)}/>
      <button type="button" disabled={busy || !value.trim()} onClick={() => void update(false)}>Save</button>
      <button type="button" disabled={busy} onClick={() => void update(true)}>Clear</button>
    </div>
    {error && <p role="alert">{error}</p>}
  </section>;
}
