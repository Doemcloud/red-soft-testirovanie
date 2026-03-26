import { api } from "./api.js";

let selectedSession = null;

function badge(status) {
  return `<span class="badge badge-${status}">${status}</span>`;
}

function el(id) { return document.getElementById(id); }

async function loadSessions() {
  const list = await api.listSessions().catch(() => []);
  const container = el("session-list");
  container.innerHTML = "";
  if (!list.length) {
    container.innerHTML = '<p style="color:var(--text-muted);font-size:.8rem;margin-top:.5rem">Нет сессий</p>';
    return;
  }
  list.forEach(s => {
    const div = document.createElement("div");
    div.className = "card";
    div.style.cursor = "pointer";
    div.innerHTML = `<div class="card-title">${s.name}</div>${badge(s.status)}`;
    div.onclick = () => openSession(s);
    container.appendChild(div);
  });
}

async function openSession(session) {
  selectedSession = session;
  const main = el("main-panel");

  main.innerHTML = `
    <div class="row" style="margin-bottom:1rem">
      <h2 class="flex-1" style="font-size:1.1rem">${session.name}</h2>
      ${badge(session.status)}
    </div>
    <div style="font-size:.8rem;color:var(--text-dim);margin-bottom:1rem">
      Образ: ${session.image_path}<br>
      Команда: ${session.target_cmd}<br>
      RAM: ${session.ram}
    </div>
    <div class="row" style="gap:.5rem;margin-bottom:1rem">
      <button class="btn btn-red btn-sm" id="btn-start"
        ${session.status !== "created" ? "disabled" : ""}>▶ Запустить ВМ</button>
      <button class="btn btn-danger btn-sm" id="btn-stop"
        ${session.status !== "running" ? "disabled" : ""}>⏹ Остановить</button>
    </div>
    <div class="section-title">Статистика событий</div>
    <pre id="stats-output">Загрузка...</pre>
    <div class="section-title" style="margin-top:1rem">Результаты анализа</div>
    <div class="row" style="gap:.5rem;flex-wrap:wrap;margin-bottom:.75rem">
      ${["attack_surface","call_graph","process_graph","syscall_summary","network_summary","taint_trace"]
        .map(t => `<button class="btn btn-dark btn-sm" data-type="${t}">${t}</button>`).join("")}
    </div>
    <pre id="result-output">Выберите тип данных.</pre>
  `;

  try {
    const stats = await api.sessionStats(session.id);
    el("stats-output").textContent = JSON.stringify(stats, null, 2);
  } catch { el("stats-output").textContent = "Нет данных"; }

  el("btn-start").onclick = async () => {
    el("btn-start").disabled = true;
    try { await api.startSession(session.id); session.status = "starting"; openSession(session); }
    catch (e) { alert(`Ошибка: ${e.message}`); }
  };

  el("btn-stop").onclick = async () => {
    el("btn-stop").disabled = true;
    try { await api.stopSession(session.id); session.status = "analyzing"; openSession(session); }
    catch (e) { alert(`Ошибка: ${e.message}`); }
  };

  main.querySelectorAll("[data-type]").forEach(btn => {
    btn.onclick = async () => {
      el("result-output").textContent = "Загрузка...";
      try {
        const data = await api.getResult(session.id, btn.dataset.type);
        el("result-output").textContent = JSON.stringify(data, null, 2);
      } catch (e) { el("result-output").textContent = `Ошибка: ${e.message}`; }
    };
  });
}

el("btn-new-session").onclick = () => {
  el("modal-overlay").classList.add("open");
  el("modal-output").style.display = "none";
};
el("btn-modal-close").onclick = () => el("modal-overlay").classList.remove("open");

el("btn-create-confirm").onclick = async () => {
  const name       = el("f-name").value.trim();
  const image_path = el("f-image").value.trim();
  const target_cmd = el("f-target").value.trim().split(/\s+/);
  const taint_input = el("f-taint").value.split(",").map(s => s.trim()).filter(Boolean);
  const ram        = el("f-ram").value.trim() || "2G";

  if (!name || !image_path || !target_cmd.length) return alert("Заполните обязательные поля");

  el("btn-create-confirm").disabled = true;
  el("btn-create-confirm").textContent = "Создание...";
  el("modal-output").style.display = "block";
  el("modal-output").textContent = "Создание сессии...";

  try {
    const res = await api.createSession({ name, image_path, target_cmd, taint_input, ram });
    el("modal-output").textContent = `Сессия создана: ${res.session_id}`;
    await loadSessions();
    setTimeout(() => {
      el("modal-overlay").classList.remove("open");
      el("btn-create-confirm").disabled = false;
      el("btn-create-confirm").textContent = "Создать";
    }, 1500);
  } catch (e) {
    el("modal-output").textContent = `Ошибка: ${e.message}`;
    el("btn-create-confirm").disabled = false;
    el("btn-create-confirm").textContent = "Создать";
  }
};

loadSessions();
setInterval(loadSessions, 10000);
