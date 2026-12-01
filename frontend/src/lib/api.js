async function json(resp) {
  if (!resp.ok) {
    let detail = resp.statusText;
    try { detail = (await resp.json()).detail ?? detail; } catch { /* not JSON */ }
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
  }
  return resp.json();
}

export const api = {
  health: () => fetch('/api/health').then(json),
  list: () => fetch('/api/reviews').then(json),
  get: (id) => fetch(`/api/reviews/${id}`).then(json),
  create: (form) => fetch('/api/reviews', { method: 'POST', body: form }).then(json),
  reportUrl: (id) => `/api/reviews/${id}/report.md`,
};

/** Subscribe to a run's events. The server replays from seq 0, and the browser's
 *  EventSource resumes with Last-Event-ID after drops; we close on `done`. */
export function subscribe(id, onEvent) {
  const es = new EventSource(`/api/reviews/${id}/events`);
  es.onmessage = (msg) => {
    const ev = JSON.parse(msg.data);
    onEvent(ev);
    if (ev.type === 'done') es.close();
  };
  return () => es.close();
}
