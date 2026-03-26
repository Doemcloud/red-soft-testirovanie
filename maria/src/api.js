const BASE = import.meta.env.VITE_OLGA_URL || "/api";

async function req(method, path, body) {
  const opts = { method, headers: { "Content-Type": "application/json" } };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(BASE + path, opts);
  if (!res.ok) throw new Error(`${method} ${path} → ${res.status}`);
  return res.json();
}

export const api = {
  listSessions:  ()           => req("GET",  "/sessions/"),
  getSession:    (id)         => req("GET",  `/sessions/${id}`),
  createSession: (data)       => req("POST", "/sessions/", data),
  startSession:  (id)         => req("POST", `/sessions/${id}/start`),
  stopSession:   (id)         => req("POST", `/sessions/${id}/stop`),
  sessionStats:  (id)         => req("GET",  `/sessions/${id}/stats`),
  takeSnapshot:  (id, name)   => req("POST", `/sessions/${id}/snapshot?name=${name}`),
  getResult:     (sid, type)  => req("GET", `/sessions/${sid}/results/${type}`),
  listResults:   (sid)        => req("GET", `/sessions/${sid}/results/`),
};
