import React, { useEffect, useReducer, useState } from 'react';
import Reasoning from '../components/Reasoning.jsx';
import StageGraph from '../components/StageGraph.jsx';
import Trace from '../components/Trace.jsx';
import { Badge, JsonView, RiskBadge } from '../components/ui.jsx';
import { subscribe } from '../lib/api.js';
import { STAGE_LABELS, initialRun, reduceRun } from '../lib/runState.js';

const TABS = ['pipeline', 'reasoning', 'agents'];

export default function RunView({ id }) {
  const [state, dispatch] = useReducer(reduceRun, initialRun);
  const [tab, setTab] = useState('pipeline');
  const [agent, setAgent] = useState(null);

  useEffect(() => subscribe(id, dispatch), [id]);

  const running = state.status === 'running';
  return (
    <div className="run">
      <div className="run-head">
        <div>
          <h2>{state.meta?.repo_url || id}</h2>
          <div className="muted small">
            {state.meta?.repo_ref && <>ref {state.meta.repo_ref} · </>}
            {state.meta?.documents?.length ? state.meta.documents.join(', ') : 'no documents'} · run {id}
          </div>
        </div>
        <div>
          {running ? <Badge kind="st-running">running…</Badge> : <Badge kind={`st-${state.status}`}>{state.status}</Badge>}
          {state.report && <RiskBadge risk={state.report.overall_risk} />}
          {state.report && <a className="btn btn-primary" href={`#/reviews/${id}/results`}>View results →</a>}
        </div>
      </div>
      {state.error && <div className="error-box">{state.error}</div>}
      {state.report && (
        <div className="info-box small">
          Review finished: {state.report.findings.length} finding(s), overall risk {state.report.overall_risk}. <a href={`#/reviews/${id}/results`}>Open the results</a>.
        </div>
      )}

      <div className="tabs">
        {TABS.map((t) => (
          <button key={t} className={`tab ${tab === t ? 'active' : ''}`} onClick={() => setTab(t)}
>
            {t}{t === 'agents' && ` (${Object.keys(state.outputs).length})`}
            {t === 'reasoning' && ` (${state.trace.filter((e) => e.type === 'thinking' || e.type === 'notes').length})`}
          </button>
        ))}
      </div>

      {tab === 'pipeline' && (
        <>
          <StageGraph stages={state.stages} selected={agent} onSelect={setAgent} />
          {state.discarded.length > 0 && (
            <div className="info-box small">Evidence validation discarded {state.discarded.length} finding(s) that cited code or sections that don't exist.</div>
          )}
          <Trace trace={state.trace} agent={agent} />
        </>
      )}
      {tab === 'reasoning' && <Reasoning trace={state.trace} />}
      {tab === 'agents' && (
        <div>
          {Object.keys(state.outputs).length === 0 && <p className="muted">No agent outputs yet.</p>}
          {Object.entries(state.outputs).map(([name, data]) => (
            <details key={name} className="agent-output">
              <summary>{STAGE_LABELS[name] || name}</summary>
              <JsonView data={data} />
            </details>
          ))}
        </div>
      )}
    </div>
  );
}
