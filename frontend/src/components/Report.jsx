import React, { useMemo, useState } from 'react';
import FindingCard from './FindingCard.jsx';
import { Badge, List, RiskBadge, SEV_ORDER, Section, SeverityCounts } from './ui.jsx';

const COV = [['implemented', 'Met'], ['partial', 'Partial'], ['missing', 'Not met'], ['unverifiable', 'Unverifiable'], ['not_applicable', 'N/A']];

const OUTCOME_KIND = { confirmed: 'critical', uncertain: 'medium', not_vetted: 'info', refuted: 'st-done' };

function HypothesisSection({ h }) {
  const order = { confirmed: 0, uncertain: 1, not_vetted: 2, refuted: 3 };
  const records = [...h.records].sort((a, b) => (order[a.final] - order[b.final]) || a.id.localeCompare(b.id));
  return (
    <Section title="Hypotheses tested (generator ⇄ skeptic)" count={h.records.length}>
      <p className="small muted">
        {h.units_examined} attack-surface units · guidance: {h.knowledge.cheatsheets || 0} OWASP cheat sheets{h.knowledge.asvs ? `, ASVS ${h.knowledge.asvs}` : ''} ·{' '}
        {Object.entries(h.counts).map(([k, v]) => `${v} ${k.replace('_', ' ')}`).join(', ')}
      </p>
      <table className="table">
        <thead><tr><th>ID</th><th>Claim</th><th>Severity</th><th>Outcome</th><th>Why</th></tr></thead>
        <tbody>{records.map((r) => (
          <tr key={r.id}>
            <td>{r.id}</td>
            <td><b>{r.claim}</b><div className="small muted">{r.unit}</div></td>
            <td><Badge kind={r.severity} /></td>
            <td><Badge kind={OUTCOME_KIND[r.final]}>{r.final.replace('_', ' ')}{r.rounds ? ` · ${r.rounds} rebuttal` : ''}</Badge></td>
            <td className="small">
              {r.final === 'refuted' && r.counter_evidence[0] && <div>Mitigated at <code>{r.counter_evidence[0].file}:{r.counter_evidence[0].start_line}</code></div>}
              {r.reason}
              {r.guidance_refs.length > 0 && <div className="muted">Guidance: {r.guidance_refs.join(', ')}</div>}
            </td>
          </tr>
        ))}</tbody>
      </table>
    </Section>
  );
}

function AsvsSection({ a }) {
  return (
    <Section title={`OWASP ASVS — Level ${a.level} (ASVS ${a.version})`} count={a.requirements_selected}>
      <p>{COV.map(([k, label]) => <Badge key={k} kind={`cov-${k}`}>{a.counts[k] || 0} {label}</Badge>)}</p>
      <table className="table">
        <thead><tr><th>Chapter</th>{COV.map(([k, label]) => <th key={k}>{label}</th>)}</tr></thead>
        <tbody>{a.chapters.map((c) => (
          <tr key={c.chapter}><td>{c.chapter}</td>{COV.map(([k]) => <td key={k}>{c.counts[k] || ''}</td>)}</tr>
        ))}</tbody>
      </table>
      {Object.keys(a.skipped_chapters).length > 0 && (
        <p className="small muted">Not applicable from the code: {Object.entries(a.skipped_chapters).map(([k, v]) => `${k} (${v})`).join('; ')}</p>
      )}
      {a.notes.length > 0 && <List items={a.notes} />}
      <p className="small muted">Per-requirement results are in Requirement coverage (IDs ASVS-…). Source: OWASP ASVS, CC BY-SA 4.0.</p>
    </Section>
  );
}

export default function Report({ report, reportUrl }) {
  const [sev, setSev] = useState('all');
  const findings = useMemo(
    () => report.findings.filter((f) => sev === 'all' || f.severity === sev),
    [report, sev],
  );
  return (
    <div className="report">
      <div className="report-hero">
        <div>
          <RiskBadge risk={report.overall_risk} /> <SeverityCounts counts={report.severity_counts} />
          <p className="lead">{report.executive_summary}</p>
          <p className="muted">{report.risk_rationale}</p>
          <p className="small muted">Testing mode: <b>{report.provenance.testing_mode || 'passive'}</b> — documents and code were analysed statically; no running system was contacted or tested.</p>
        </div>
        <a className="btn" href={reportUrl} download>Download Markdown</a>
      </div>

      <Section title="Findings" count={report.findings.length}>
        <div className="filters">
          {['all', ...SEV_ORDER].map((s) => (
            <button key={s} className={`chip ${sev === s ? 'active' : ''}`} onClick={() => setSev(s)}>
              {s}{s !== 'all' && report.severity_counts[s] ? ` (${report.severity_counts[s]})` : ''}
            </button>
          ))}
        </div>
        {findings.length === 0 && <p className="muted">No findings at this severity.</p>}
        {findings.map((f) => <FindingCard key={f.id} f={f} />)}
      </Section>

      {report.root_causes.length > 0 && (
        <Section title="Root causes" count={report.root_causes.length}>
          <List items={report.root_causes.map((r) => <><b>{r.name}</b> — {r.description}</>)} />
        </Section>
      )}

      {report.roadmap.length > 0 && (
        <Section title="Remediation roadmap">
          {['immediate', 'short_term', 'long_term'].map((h) => {
            const items = report.roadmap.filter((r) => r.horizon === h);
            return items.length ? (
              <div key={h}><h4>{h.replace('_', ' ')}</h4><List items={items.map((r) => r.action)} /></div>
            ) : null;
          })}
        </Section>
      )}

      {report.threats.length > 0 && (
        <Section title="Threat model (STRIDE)" count={report.threats.length} defaultOpen={false}>
          <table className="table">
            <thead><tr><th>ID</th><th>STRIDE</th><th>Threat</th><th>L / I</th><th>Mitigations</th><th>Gaps</th></tr></thead>
            <tbody>{report.threats.map((t) => (
              <tr key={t.id}><td>{t.id}</td><td>{t.stride.replaceAll('_', ' ')}</td>
                <td><b>{t.title}</b><div className="small muted">{t.description}</div></td>
                <td>{t.likelihood} / {t.impact}</td><td className="small">{t.existing_mitigations.join('; ')}</td>
                <td className="small">{t.gaps.join('; ')}</td></tr>
            ))}</tbody>
          </table>
        </Section>
      )}

      {report.asvs && <AsvsSection a={report.asvs} />}
      {report.hypotheses && <HypothesisSection h={report.hypotheses} />}

      {report.requirement_coverage.length > 0 && (
        <Section title="Requirement coverage (ERD · PRD · ASVS)" count={report.requirement_coverage.length} defaultOpen={false}>
          <table className="table">
            <thead><tr><th>Requirement</th><th>Status</th><th>Notes</th></tr></thead>
            <tbody>{report.requirement_coverage.map((c) => (
              <tr key={c.requirement_id}><td>{c.requirement_id}</td><td><Badge kind={`cov-${c.status}`}>{c.status}</Badge></td><td className="small">{c.notes}</td></tr>
            ))}</tbody>
          </table>
        </Section>
      )}

      <Section title="Positive observations" count={report.positive_observations.length} defaultOpen={false}><List items={report.positive_observations} /></Section>
      <Section title="Open questions" count={report.open_questions.length} defaultOpen={false}><List items={report.open_questions} /></Section>
      <Section title="Limitations" count={report.limitations.length}><List items={report.limitations} /></Section>
      <Section title="Guardrail notes" count={report.guardrail_notes.length} defaultOpen={false}><List items={report.guardrail_notes} /></Section>
      <Section title="Discarded findings" count={report.discarded_findings.length} defaultOpen={false}>
        <List items={report.discarded_findings.map((d) => <><Badge kind="doc">{d.agent}</Badge> {d.title} — <span className="muted">{d.reason}</span></>)} />
      </Section>
      <Section title="Scanner hits judged false positive" count={report.false_positive_scanner_hits.length} defaultOpen={false}>
        <List items={report.false_positive_scanner_hits.map((h) => <><code>{h.file}:{h.line}</code> {h.scanner}:{h.rule_id} — <span className="muted">{h.rationale}</span></>)} />
      </Section>
    </div>
  );
}
