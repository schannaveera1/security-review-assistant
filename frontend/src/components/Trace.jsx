import React, { useEffect, useRef, useState } from 'react';
import { STAGE_LABELS } from '../lib/runState.js';
import { fmtMs } from './ui.jsx';

export default function Trace({ trace, agent }) {
  const [showThinking, setShowThinking] = useState(true);
  const endRef = useRef(null);
  const items = trace.filter((e) => (!agent || e.agent === agent) && (showThinking || e.type !== 'thinking'));
  useEffect(() => { endRef.current?.scrollIntoView({ block: 'nearest' }); }, [items.length]);

  return (
    <div className="trace">
      <div className="trace-head">
        <strong>Agent trace</strong>{agent && <span className="muted"> — {STAGE_LABELS[agent]}</span>}
        <label className="small"><input type="checkbox" checked={showThinking} onChange={(e) => setShowThinking(e.target.checked)} /> reasoning summaries</label>
      </div>
      <div className="trace-body">
        {items.length === 0 && <p className="muted">No activity yet.</p>}
        {items.map((e, i) => <TraceRow key={i} e={e} />)}
        <div ref={endRef} />
      </div>
    </div>
  );
}

function TraceRow({ e }) {
  const [open, setOpen] = useState(false);
  const who = <span className="trace-agent">{e.agent}</span>;
  if (e.type === 'thinking') {
    return <div className="trace-row thinking">{who}<span className="trace-text">💭 {e.text}</span></div>;
  }
  if (e.type === 'notes') {
    return <div className="trace-row thinking">{who}<span className="trace-text">📝 {e.text}</span></div>;
  }
  if (e.type === 'policy') {
    return <div className={`trace-row ${e.status === 'blocked' ? 'warn' : 'progress'}`}>{who}<span className="trace-text">🛡 policy {e.policy}: {e.status}{e.tool ? ` (${e.tool})` : ''}</span></div>;
  }
  if (e.type === 'progress') {
    return <div className="trace-row progress">{who}<span className="trace-text">▸ {e.message}</span></div>;
  }
  if (e.type === 'warning') {
    return <div className="trace-row warn">{who}<span className="trace-text">⚠ {String(e.message).split('\n').filter(Boolean).slice(-1)[0]}</span></div>;
  }
  if (e.type === 'tool_call') {
    return (
      <div className="trace-row call">{who}
        <code>{e.tool}</code> <span className="muted small">{JSON.stringify(e.args)}</span>
      </div>
    );
  }
  return (
    <div className={`trace-row result ${e.status}`} onClick={() => setOpen(!open)}>
      {who}<span className="muted small">↳ {e.tool} {e.status} · {fmtMs(e.took_ms)}</span>
      {open && <pre className="trace-output">{e.output}</pre>}
    </div>
  );
}
