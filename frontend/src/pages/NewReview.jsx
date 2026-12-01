import React, { useEffect, useState } from 'react';
import { api } from '../lib/api.js';

function DocInput({ label, hint, name, state, setState }) {
  return (
    <fieldset className="doc-input">
      <legend>{label}</legend>
      <p className="small muted">{hint}</p>
      <div className="tabs-inline">
        {['file', 'text'].map((m) => (
          <button type="button" key={m} className={`chip ${state.mode === m ? 'active' : ''}`} onClick={() => setState({ ...state, mode: m })}>
            {m === 'file' ? 'Upload file' : 'Paste text'}
          </button>
        ))}
      </div>
      {state.mode === 'file' ? (
        <input type="file" name={`${name}_file`} accept=".md,.markdown,.txt,.pdf,.docx" onChange={(e) => setState({ ...state, file: e.target.files[0] })} />
      ) : (
        <textarea rows={8} placeholder="Paste Markdown or plain text…" value={state.text} onChange={(e) => setState({ ...state, text: e.target.value })} />
      )}
    </fieldset>
  );
}

function LlmStatus({ llm }) {
  if (llm.provider === 'anthropic') {
    return llm.credentials ? null : (
      <div className="warn-box">No ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN is set on the server; Claude calls will fail unless an `ant auth login` profile is configured.</div>
    );
  }
  if (!llm.reachable) {
    return <div className="warn-box">Ollama is not reachable at {llm.host}. Start it with <code>ollama serve</code>. {llm.error}</div>;
  }
  if (!llm.model_available) {
    return <div className="warn-box">Model <code>{llm.model}</code> is not pulled. Run <code>ollama pull {llm.model}</code>.</div>;
  }
  return (
    <div className="info-box small">
      Local model <b>{llm.model}</b>{llm.parameter_size && ` (${llm.parameter_size}${llm.quantization ? `, ${llm.quantization}` : ''})`} via Ollama {llm.version} ·
      context {llm.effective_num_ctx?.toLocaleString()} tokens{llm.model_context_length ? ` (model max ${llm.model_context_length.toLocaleString()})` : ''} ·
      tool calling {llm.tools ? 'on' : 'off — agents use code-selected excerpts only'} · capabilities: {(llm.capabilities || []).join(', ') || 'unknown'}
    </div>
  );
}

export default function NewReview() {
  const [health, setHealth] = useState(null);
  const [repoUrl, setRepoUrl] = useState('');
  const [repoRef, setRepoRef] = useState('');
  const [repoPath, setRepoPath] = useState('');
  const [erd, setErd] = useState({ mode: 'file', file: null, text: '' });
  const [prd, setPrd] = useState({ mode: 'file', file: null, text: '' });
  const [effort, setEffort] = useState('');
  const [model, setModel] = useState('');
  const [asvsLevel, setAsvsLevel] = useState('');
  const [hypotheses, setHypotheses] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => { api.health().then(setHealth).catch(() => {}); }, []);

  async function submit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    const form = new FormData();
    if (repoPath) form.append('repo_path', repoPath); else form.append('repo_url', repoUrl);
    if (repoRef) form.append('repo_ref', repoRef);
    if (effort) form.append('effort', effort);
    if (model.trim()) form.append('model', model.trim());
    if (asvsLevel !== '') form.append('asvs_level', asvsLevel);
    if (!hypotheses) form.append('hypotheses', 'false');
    for (const [key, s] of [['erd', erd], ['prd', prd]]) {
      if (s.mode === 'file' && s.file) form.append(`${key}_file`, s.file);
      if (s.mode === 'text' && s.text.trim()) form.append(`${key}_text`, s.text);
    }
    try {
      const { id } = await api.create(form);
      window.location.hash = `#/reviews/${id}`;
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  const missingScanners = health ? Object.entries(health.scanners).filter(([, ok]) => !ok).map(([n]) => n) : [];
  return (
    <form className="new-review" onSubmit={submit}>
      <h2>New security review</h2>
      <p className="muted">Six agents analyze the ERD, the PRD, and the repository, then a lead reviewer correlates validated findings into one report.
        {' '}With a local model, expect a review to take several minutes; agents run one at a time unless REVIEW_LLM_CONCURRENCY is raised.</p>

      {health && <LlmStatus llm={health.llm} />}
      {missingScanners.length > 0 && <div className="info-box">Not installed: {missingScanners.join(', ')}. Built-in fallbacks will be used and the report will note reduced coverage.</div>}

      <fieldset>
        <legend>Repository</legend>
        <label>GitHub URL<input type="url" placeholder="https://github.com/org/repo" value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} disabled={!!repoPath} required={!repoPath} /></label>
        <label>Branch or tag <span className="muted">(optional)</span><input placeholder="main" value={repoRef} onChange={(e) => setRepoRef(e.target.value)} /></label>
        {health?.allow_local_repos && (
          <label>…or local path <span className="muted">(dev only)</span><input placeholder="/path/to/repo" value={repoPath} onChange={(e) => setRepoPath(e.target.value)} /></label>
        )}
        <p className="small muted">Private repos: set GITHUB_TOKEN on the server. The repo is cloned shallowly with hooks, submodules, and LFS disabled; nothing in it is executed.</p>
      </fieldset>

      <div className="two-col">
        <DocInput label="ERD — Engineering Requirements" name="erd" state={erd} setState={setErd}
          hint="Components, data flows, auth design, stated controls. .md .txt .pdf .docx" />
        <DocInput label="PRD — Product Requirements" name="prd" state={prd} setState={setPrd}
          hint="Users, roles, features, data sensitivity, compliance. .md .txt .pdf .docx" />
      </div>

      <fieldset>
        <legend>OWASP ASVS checklist</legend>
        {health?.asvs?.available ? (
          <label>Level
            <select value={asvsLevel} onChange={(e) => setAsvsLevel(e.target.value)}>
              <option value="">Default (L{health.asvs.default_level})</option>
              <option value="0">Off</option>
              {[1, 2, 3].map((l) => <option key={l} value={l}>L{l} — {health.asvs.counts_by_level[l]} requirements before applicability filtering</option>)}
            </select>
          </label>
        ) : (
          <p className="small muted">ASVS {health?.asvs?.version || ''} not installed — run <code>uv run python scripts/fetch_asvs.py</code> on the server to enable the checklist.</p>
        )}
        <p className="small muted">Each applicable requirement gets met / partial / not met / unverifiable / N/A. With a local model, expect roughly 1–3 minutes per chapter batch.</p>
      </fieldset>

      <fieldset>
        <legend>Hypotheses ⇄ skeptic</legend>
        <label><input type="checkbox" checked={hypotheses} onChange={(e) => setHypotheses(e.target.checked)} />
          {' '}Generate vulnerability hypotheses per route from OWASP guidance and have a skeptic agent try to refute each one</label>
        <p className="small muted">
          {health?.cheatsheets?.count ? `${health.cheatsheets.count} OWASP cheat sheets installed.` : <>No cheat sheets installed — run <code>uv run python scripts/fetch_cheatsheets.py</code>; hypotheses will rely on model knowledge.</>}
          {' '}Adds the most model calls of any stage; untick for quick runs.
        </p>
      </fieldset>

      <fieldset>
        <legend>Model</legend>
        {health?.llm?.provider === 'ollama' && (
          <label>Model override <span className="muted">(any pulled Ollama model; blank = server default)</span>
            <input placeholder={health.llm.model} value={model} onChange={(e) => setModel(e.target.value)} />
          </label>
        )}
        <label>Effort for all agents
          <select value={effort} onChange={(e) => setEffort(e.target.value)}>
            <option value="">Per-agent defaults</option>
            {['low', 'medium', 'high', 'xhigh', 'max'].map((x) => <option key={x}>{x}</option>)}
          </select>
        </label>
        {health?.llm?.provider === 'ollama'
          ? <p className="small muted">Local models don't use effort levels; <b>low</b> turns model thinking off (faster), anything else leaves it on when the model supports it.</p>
          : health && <p className="small muted">Models: {[...new Set(Object.values(health.agents).map((a) => a.model))].join(', ')}</p>}
      </fieldset>

      {error && <div className="error-box">{error}</div>}
      <button className="btn btn-primary btn-lg" disabled={submitting}>{submitting ? 'Starting…' : 'Run security review'}</button>
    </form>
  );
}
