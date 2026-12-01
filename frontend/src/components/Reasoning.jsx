import React, { useState } from 'react';
import { STAGE_LABELS } from '../lib/runState.js';

/** The model's thinking and working notes, grouped by agent, in the order they happened. */
export default function Reasoning({ trace }) {
  const [kind, setKind] = useState('all');
  const byAgent = {};
  for (const e of trace) {
    if (e.type !== 'thinking' && e.type !== 'notes') continue;
    if (kind !== 'all' && e.type !== kind) continue;
    (byAgent[e.agent] ||= []).push(e);
  }
  const agents = Object.keys(byAgent);
  return (
    <div className="reasoning">
      <div className="trace-head">
        <strong>Agent reasoning</strong>
        <span className="small">
          {[['all', 'thinking + notes'], ['notes', 'notes only'], ['thinking', 'thinking only']].map(([k, label]) => (
            <label key={k} style={{ marginLeft: 12 }}>
              <input type="radio" name="reasoning-kind" checked={kind === k} onChange={() => setKind(k)} /> {label}
            </label>
          ))}
        </span>
      </div>
      {agents.length === 0 && <p className="muted">No reasoning recorded yet. It appears here as each agent thinks.</p>}
      {agents.map((a) => {
        const items = byAgent[a];
        const notes = items.filter((e) => e.type === 'notes').length;
        return (
          <details key={a} className="agent-output" open={agents.length <= 3}>
            <summary>
              {STAGE_LABELS[a] || a}
              <span className="muted small"> — {items.length - notes} thinking step(s), {notes} note(s)</span>
            </summary>
            {items.map((e, i) => (
              <div key={i} className={`reason-block ${e.type}`}>
                <div className="reason-kind small">
                  {e.type === 'notes' ? '📝 Working notes' : '💭 Thinking'}
                  {e.step != null && ` · step ${e.step}`}
                  <span className="muted"> · {e.text.length.toLocaleString()} chars</span>
                </div>
                <pre className="reason-text">{e.text.trim()}</pre>
              </div>
            ))}
          </details>
        );
      })}
    </div>
  );
}
