import React, { useState } from 'react';
import { Badge } from './ui.jsx';

export default function FindingCard({ f }) {
  const [open, setOpen] = useState(f.severity === 'critical');
  return (
    <div className={`finding sev-border-${f.severity}`}>
      <div className="finding-head" onClick={() => setOpen(!open)}>
        <span className="finding-id">{f.id}</span>
        <Badge kind={f.severity} />
        <Badge kind="priority">{f.priority}</Badge>
        <strong className="finding-title">{f.title}</strong>
        <span className="muted small">confidence {f.confidence} · {f.sources.join(' + ')}</span>
      </div>
      {open && (
        <div className="finding-body">
          <div className="meta-row small">
            <span>Category: <b>{f.category}</b></span>
            {f.cwes.length > 0 && <span>CWE: <b>{f.cwes.join(', ')}</b></span>}
            <span>Root cause: <b>{f.root_cause}</b></span>
            <span className="muted">merged from {f.merged_from.join(', ')}</span>
          </div>
          <p className="prewrap">{f.description}</p>
          <div className="callout"><b>Why this rating.</b> {f.rationale}</div>
          <div className="callout good"><b>Recommendation.</b> {f.recommendation}</div>
          {f.doc_refs.length > 0 && <p className="small">Design references: {f.doc_refs.map((d) => <Badge key={d} kind="doc">{d}</Badge>)}</p>}
          {f.evidence.map((ev, i) => (
            <div key={i} className="evidence">
              <div className="evidence-head"><code>{ev.file}:{ev.start_line}{ev.end_line !== ev.start_line ? `-${ev.end_line}` : ''}</code></div>
              <pre className="code">{ev.snippet.split('\n').map((line, n) => (
                <div key={n}><span className="ln">{ev.start_line + n}</span>{line}</div>
              ))}</pre>
            </div>
          ))}
          {f.scanner_hits.length > 0 && <p className="small muted">Scanner hits: {f.scanner_hits.join(', ')}</p>}
          {f.notes.length > 0 && <ul className="small muted">{f.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
        </div>
      )}
    </div>
  );
}
