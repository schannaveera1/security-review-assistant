import React, { useState } from 'react';

export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export function Badge({ kind, children }) {
  return <span className={`badge badge-${kind}`}>{children ?? kind}</span>;
}

export function RiskBadge({ risk }) {
  if (!risk) return null;
  return <span className={`risk risk-${risk}`}>{risk.toUpperCase()} RISK</span>;
}

export function SeverityCounts({ counts }) {
  if (!counts) return null;
  return (
    <span className="sev-counts">
      {SEV_ORDER.filter((s) => counts[s]).map((s) => (
        <Badge key={s} kind={s}>{counts[s]} {s}</Badge>
      ))}
    </span>
  );
}

export function Section({ title, count, children, defaultOpen = true }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <section className="section">
      <h3 className="section-title" onClick={() => setOpen(!open)}>
        <span className="caret">{open ? '▾' : '▸'}</span> {title}
        {count != null && <span className="muted"> · {count}</span>}
      </h3>
      {open && <div className="section-body">{children}</div>}
    </section>
  );
}

export function List({ items }) {
  if (!items?.length) return <p className="muted">None.</p>;
  return <ul className="plain-list">{items.map((i, n) => <li key={n}>{i}</li>)}</ul>;
}

export function JsonView({ data }) {
  return <pre className="json">{JSON.stringify(data, null, 2)}</pre>;
}

export function fmtMs(ms) {
  if (ms == null) return '';
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}
