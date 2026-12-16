import React, {useRef} from 'react';
import {createRoot} from 'react-dom/client';
import WarningSummary from '../../src/WarningSummary';
import '../../src/styles.css';

function Fixture() {
  const dialog = useRef<HTMLDialogElement>(null);
  const list = Array.from({length:40}, (_, i) => <React.Fragment key={i}>Synthetic warning {i + 1}. {'Reading notes remain unverified. '.repeat(14)}<a href="#reference">Reference {i + 1}</a></React.Fragment>);
  return <main style={{padding:24}}>
    <p>SYNTHETIC FIXTURE — no experiment or service requests</p>
    <h1>Warning interaction fixture</h1>
    <div style={{display:'flex',justifyContent:'flex-end',gap:8}}>
      <WarningSummary label="None" warnings={[]} />
      <WarningSummary label="Single" warnings={['A recorded claim is not independently verified execution.']} />
      <WarningSummary label="Long list" warnings={list} />
      <button onClick={()=>dialog.current?.showModal()}>Open modal</button>
    </div>
    <div role="alert" className="notice error">Synthetic integrity blocker remains visible.</div>
    <dialog ref={dialog} style={{maxWidth:'90%',padding:24}}>
      <h2>Read-only modal</h2>
      <WarningSummary label="Modal evidence" warnings={list} />
      <button onClick={()=>dialog.current?.close()}>Close modal</button>
    </dialog>
  </main>;
}
createRoot(document.getElementById('root')!).render(<Fixture />);
