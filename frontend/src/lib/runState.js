// Folds the run's event stream into view state. Pure: (state, event) -> state.

export const STAGE_LAYOUT = [
  { col: 'Ingest', stages: ['ingest'] },
  { col: 'Understand', stages: ['erd', 'prd', 'architecture', 'scanners'] },
  { col: 'Analyze', stages: ['code_scan', 'design_review', 'asvs'] },
  { col: 'Challenge', stages: ['hypothesis'] },
  { col: 'Validate', stages: ['validate'] },
  { col: 'Decide', stages: ['lead_review'] },
  { col: 'Report', stages: ['finalize'] },
];

export const STAGE_LABELS = {
  ingest: 'Ingest docs + repo', erd: '① ERD analyst', prd: '② PRD analyst',
  architecture: '③ Architecture', scanners: 'Scanners', code_scan: '④ Code scan',
  design_review: '⑤ Design review', asvs: '⑦ ASVS checklist', hypothesis: '⑧⑨ Hypotheses ⇄ skeptic', skeptic: '⑨ Skeptic', validate: 'Evidence validation',
  lead_review: '⑥ Lead reviewer', finalize: 'Finalize',
};

export const initialRun = {
  status: 'running', stages: {}, trace: [], outputs: {}, discarded: [],
  warnings: [], inventory: null, report: null, error: null, meta: null,
};

export function reduceRun(state, ev) {
  switch (ev.type) {
    case 'run_started':
      return { ...state, meta: ev };
    case 'stage': {
      const prev = state.stages[ev.stage] || {};
      return { ...state, stages: { ...state.stages, [ev.stage]: { ...prev, ...ev } } };
    }
    case 'tool_call':
    case 'tool_result':
    case 'thinking':
    case 'notes':
    case 'progress':
    case 'policy':
      return { ...state, trace: [...state.trace, ev] };
    case 'warning':
      return { ...state, warnings: [...state.warnings, ev], trace: [...state.trace, ev] };
    case 'agent_output':
      return { ...state, outputs: { ...state.outputs, [ev.agent]: ev.data } };
    case 'discarded':
      return { ...state, discarded: [...state.discarded, ev] };
    case 'inventory':
      return { ...state, inventory: ev.data };
    case 'result':
      return { ...state, report: ev.report };
    case 'error':
      return { ...state, error: ev.message };
    case 'done':
      return { ...state, status: ev.status };
    default:
      return state;
  }
}
