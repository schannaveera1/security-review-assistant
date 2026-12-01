import React from 'react';
import { Badge, fmtMs } from './ui.jsx';

export default function Provenance({ p }) {
  const tokens = p.agents.reduce((n, a) => n + a.input_tokens + a.output_tokens, 0);
  return (
    <div className="provenance">
      <table className="table">
        <tbody>
          <tr><th>Repository</th><td>{p.repo_url}</td></tr>
          <tr><th>Ref / commit</th><td>{p.repo_ref || 'default branch'} · <code>{p.commit_sha || 'unknown'}</code></td></tr>
          <tr><th>Run</th><td>{p.started_at} → {p.finished_at}</td></tr>
          <tr><th>Total tokens</th><td>{tokens.toLocaleString()}</td></tr>
        </tbody>
      </table>
      <h4>Documents</h4>
      <table className="table"><tbody>{p.documents.map((d) => (
        <tr key={d.role}><td>{d.role.toUpperCase()}</td><td>{d.filename}</td><td>{d.sections} sections</td><td><code className="small">{d.sha256.slice(0, 16)}…</code></td></tr>
      ))}</tbody></table>
      <h4>Scanners</h4>
      <table className="table"><tbody>{p.scanners.map((s) => (
        <tr key={s.name}><td>{s.name}</td><td><Badge kind={`st-${s.status}`}>{s.status}</Badge></td><td>{s.version}</td><td>{s.hit_count} hits</td><td className="small muted">{s.error}</td></tr>
      ))}</tbody></table>
      <h4>Agents</h4>
      <table className="table">
        <thead><tr><th>Agent</th><th>Status</th><th>Model</th><th>Turns</th><th>Tools</th><th>Tokens in/out (cached)</th><th>Time</th></tr></thead>
        <tbody>{p.agents.map((a) => (
          <tr key={a.agent}><td>{a.agent}</td><td><Badge kind={`st-${a.status}`}>{a.status}</Badge></td>
            <td className="small">{a.provider && `${a.provider}:`}{a.model} {a.effort && `· ${a.effort}`}</td><td>{a.turns}</td><td>{a.tool_calls}</td>
            <td className="small">{a.input_tokens.toLocaleString()} / {a.output_tokens.toLocaleString()} ({a.cache_read_tokens.toLocaleString()})</td>
            <td>{fmtMs(a.took_ms)}</td></tr>
        ))}</tbody>
      </table>
    </div>
  );
}
