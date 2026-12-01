import React from 'react';
import { STAGE_LABELS, STAGE_LAYOUT } from '../lib/runState.js';
import { fmtMs } from './ui.jsx';

export default function StageGraph({ stages, onSelect, selected }) {
  return (
    <div className="dag">
      {STAGE_LAYOUT.map((col, i) => (
        <React.Fragment key={col.col}>
          {i > 0 && <div className="dag-arrow">→</div>}
          <div className="dag-col">
            <div className="dag-col-title">{col.col}</div>
            {col.stages.map((name) => {
              const s = stages[name] || { status: 'pending' };
              return (
                <button
                  key={name}
                  className={`dag-node status-${s.status} ${selected === name ? 'selected' : ''}`}
                  onClick={() => onSelect?.(selected === name ? null : name)}
                  title={s.summary || s.error || ''}
                >
                  <div className="dag-node-head">
                    <span className="dot" />
                    <strong>{STAGE_LABELS[name]}</strong>
                    <span className="muted small">{fmtMs(s.took_ms)}</span>
                  </div>
                  {s.model && <div className="small muted">{s.model} · {s.effort}</div>}
                  {s.usage?.tool_calls > 0 && <div className="small muted">{s.usage.tool_calls} tool calls · {s.usage.turns} turns</div>}
                  {(s.summary || s.error) && <div className="small node-summary">{s.summary || s.error}</div>}
                </button>
              );
            })}
          </div>
        </React.Fragment>
      ))}
    </div>
  );
}
