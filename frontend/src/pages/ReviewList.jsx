import React, { useEffect, useState } from 'react';
import { api } from '../lib/api.js';
import { Badge, RiskBadge, SeverityCounts } from '../components/ui.jsx';

export default function ReviewList() {
  const [runs, setRuns] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    const load = () => api.list().then(setRuns).catch((e) => setError(e.message));
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);

  if (error) return <div className="error-box">{error}</div>;
  if (!runs) return <p className="muted">Loading…</p>;
  if (!runs.length) {
    return (
      <div className="empty">
        <h2>No reviews yet</h2>
        <p className="muted">Submit an ERD, a PRD, and a GitHub repository to run the nine-agent security review.</p>
        <a className="btn btn-primary" href="#/new">Start a review</a>
      </div>
    );
  }
  return (
    <div>
      <h2>Reviews</h2>
      <table className="table runs">
        <thead><tr><th>Started</th><th>Repository</th><th>Documents</th><th>Status</th><th>Result</th><th></th></tr></thead>
        <tbody>
          {runs.map((r) => (
            <tr key={r.id} onClick={() => { window.location.hash = `#/reviews/${r.id}`; }}>
              <td>{new Date(r.created_at * 1000).toLocaleString()}</td>
              <td>{r.repo_url}{r.repo_ref && <span className="muted"> @ {r.repo_ref}</span>}</td>
              <td className="small">{r.documents?.join(', ') || <span className="muted">none</span>}</td>
              <td><Badge kind={`st-${r.status}`}>{r.status}</Badge></td>
              <td>{r.overall_risk && <><RiskBadge risk={r.overall_risk} /> <SeverityCounts counts={r.severity_counts} /></>}</td>
              <td>{r.status === 'done' && r.overall_risk && (
                <a className="btn" href={`#/reviews/${r.id}/results`} onClick={(e) => e.stopPropagation()}>Results</a>
              )}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
