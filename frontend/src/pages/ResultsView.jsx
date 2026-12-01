import React, { useEffect, useState } from 'react';
import Provenance from '../components/Provenance.jsx';
import Report from '../components/Report.jsx';
import { Badge, RiskBadge } from '../components/ui.jsx';
import { api } from '../lib/api.js';

/** The review results on their own page: report and provenance, without the live run trace. */
export default function ResultsView({ id }) {
  const [run, setRun] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    let timer;
    const load = () => api.get(id).then((r) => {
      setRun(r);
      if (!r.report && r.status === 'running') timer = setTimeout(load, 5000);
    }).catch((e) => setError(e.message));
    load();
    return () => clearTimeout(timer);
  }, [id]);

  if (error) return <div className="error-box">{error}</div>;
  if (!run) return <p className="muted">Loading…</p>;
  const back = <a className="btn" href={`#/reviews/${id}`}>Run details &amp; reasoning</a>;
  if (!run.report) {
    return (
      <div className="empty">
        <h2>No results yet</h2>
        <p className="muted">This review is <Badge kind={`st-${run.status}`}>{run.status}</Badge>. Results appear here when it finishes.</p>
        {back}
      </div>
    );
  }
  return (
    <div className="run">
      <div className="run-head">
        <div>
          <h2>Results — {run.repo_url || id}</h2>
          <div className="muted small">
            {run.repo_ref && <>ref {run.repo_ref} · </>}
            {run.documents?.length ? run.documents.join(', ') : 'no documents'} · run {id}
          </div>
        </div>
        <div><RiskBadge risk={run.report.overall_risk} /> {back}</div>
      </div>
      <Report report={run.report} reportUrl={api.reportUrl(id)} />
      <details className="agent-output">
        <summary>Provenance — models, tokens, scanner versions, commit</summary>
        <Provenance p={run.report.provenance} />
      </details>
    </div>
  );
}
