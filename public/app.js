const app = document.getElementById("app"), B = (s) => btoa(String.fromCharCode(...new Uint8Array(s))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=/g,"");
const rnd = () => B(crypto.getRandomValues(new Uint8Array(32)));
let token = null, me = null;
// Construção segura do DOM: só textContent, nunca innerHTML com dados da API
const h = (tag, text, attrs = {}, ...kids) => { const n = Object.assign(document.createElement(tag), attrs); if (text) n.textContent = text; n.append(...kids); return n; };
const show = (...n) => app.replaceChildren(...n);
async function api(path, opt = {}) {
  const r = await fetch(path, { ...opt, headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" } });
  return { ok: r.ok, data: await r.json() };
}
async function login() {
  const verifier = rnd(), state = rnd();
  sessionStorage.setItem("v", verifier); sessionStorage.setItem("s", state);
  const challenge = B(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const p = new URLSearchParams({ response_type: "code", client_id: "medisafe-web", redirect_uri: location.origin + "/", code_challenge: challenge, code_challenge_method: "S256", state, scope: "patients:read appointments:read appointments:write records:read prescriptions:sign audit:read" });
  location.href = "/oauth/authorize?" + p;
}
async function exchange(code) {
  const body = new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: sessionStorage.getItem("v") || "", client_id: "medisafe-web", redirect_uri: location.origin + "/" });
  const r = await fetch("/oauth/token", { method: "POST", body });
  sessionStorage.removeItem("v"); sessionStorage.removeItem("s"); history.replaceState(null, "", "/");
  return r.ok ? (await r.json()).access_token : null; // token só em memória, nunca em localStorage
}
function table(rows) {
  if (!rows.length) return h("p", "Sem dados.");
  const k = Object.keys(rows[0]);
  return h("table", "", {}, h("tr", "", {}, ...k.map((x) => h("th", x))), ...rows.map((r) => h("tr", "", {}, ...k.map((x) => h("td", String(r[x]))))));
}
const denied = (msg) => h("div", "", { className: "card", style: "border-color:var(--bad)" },
  h("b", "🚫 Acesso negado", { className: "err" }), h("p", msg || "Não tem permissão para ver este conteúdo."));
async function list(path, title) { const r = await api(path); show(nav(), h("h2", title), r.ok ? table(r.data) : denied(r.data.error)); }
const nav = () => h("div", "", { className: "card" }, h("b", `${me.name} (${me.role}) `),
  ...(me.role === "PACIENTE" ? [h("button", "O meu prontuário", { onclick: () => record(me.id) })] : []),
  ...(me.role !== "PACIENTE" ? [h("button", "Pacientes", { onclick: patients })] : []),
  h("button", "Consultas", { className: "alt", onclick: () => list("/api/appointments", "Consultas") }),
  ...(me.role === "ADMIN" ? [h("button", "Auditoria", { className: "alt", onclick: () => list("/api/audit", "Auditoria") }),
    h("button", "Verificar cadeia", { className: "alt", onclick: async () => alert(JSON.stringify((await api("/api/audit/verify")).data)) })] : []),
  h("button", "Terminar sessão", { className: "alt", onclick: () => { token = null; start(); } }));
async function patients() {
  const r = await api("/api/patients");
  show(nav(), h("h2", "Pacientes"), ...r.data.map((p) => h("button", p.name, { className: "alt", onclick: () => record(p.id) })));
}
async function record(id) {
  const r = await api(`/api/patients/${id}/record`);
  if (!r.ok) return show(nav(), denied(r.data.error));
  // O botão aparece sempre, mesmo com o texto corrompido: permite confirmar, de forma independente,
  // que o endpoint /verify também deteta a adulteração (e não apenas a leitura do prontuário).
  const rx = r.data.prescriptions.map((p) => h("p", "", {},
    p.corrupted
      ? h("span", "", { className: "err" }, h("b", "⚠ Registo corrompido"), ` — texto cifrado de ${p.createdAt.slice(0, 10)} não corresponde mais ao original (foi alterado fora da aplicação). `)
      : `${p.text} (${p.createdAt.slice(0, 10)}) `,
    h("button", "Verificar assinatura RSA", { className: "alt", onclick: async (e) => {
      const v = await api(`/api/prescriptions/${p.id}/verify`);
      e.target.replaceWith(v.data.corrupted ? h("b", "⚠ Não foi possível decifrar para verificar", { className: "err" })
        : h("b", v.data.valid ? "✅ Assinatura válida" : "❌ Assinatura INVÁLIDA", { className: v.data.valid ? "ok" : "err" })); } })));
  const form = me.role === "MEDICO" ? h("form", "", { className: "card", onsubmit: async (e) => { e.preventDefault();
    await api(`/api/patients/${id}/prescriptions`, { method: "POST", body: JSON.stringify({ text: e.target.t.value }) }); record(id); } },
    h("label", "Nova receita", {}, h("input", "", { name: "t", required: true, maxLength: 500 })), h("button", "Assinar com RSA")) : "";
  const dx = r.data.diagnosesCorrupted
    ? h("p", "⚠ Diagnósticos corrompidos: não foi possível decifrar.", { className: "err" })
    : h("ul", "", {}, ...r.data.diagnoses.map((d) => h("li", d)));
  show(nav(), h("h2", "Prontuário"), h("div", "", { className: "card" }, h("h3", "Diagnósticos"), dx),
    h("div", "", { className: "card" }, h("h3", "Receitas"), ...rx), form);
}
async function start() {
  const code = new URLSearchParams(location.search).get("code"), st = new URLSearchParams(location.search).get("state");
  if (code && st === sessionStorage.getItem("s")) token = await exchange(code);
  if (!token) return show(h("div", "", { className: "card" }, h("h2", "Aviso de privacidade"),
    h("p", "Os seus dados de saúde (categoria especial, Art. 9.º do RGPD) são tratados para prestação de cuidados de saúde (Art. 9.º, n.º 2, al. h). São cifrados em repouso (AES-256) e em trânsito (TLS), e só acedem a eles os profissionais atribuídos. Cada acesso fica registado. Pode exercer os direitos de acesso, retificação, limitação e portabilidade junto do encarregado de proteção de dados ([email do DPO]) e reclamar à CNPD."),
    h("label", "", {}, h("input", "", { type: "checkbox", id: "ok", style: "width:auto;margin-right:8px", onchange: (e) => { document.getElementById("go").disabled = !e.target.checked; } }), "Li o aviso de privacidade"),
    h("button", "Iniciar sessão (OAuth 2.0 + PKCE)", { id: "go", disabled: true, onclick: () => { sessionStorage.setItem("ack", "1"); login(); } })));
  if (sessionStorage.getItem("ack") === "1") { await api("/api/privacy-ack", { method: "POST" }); sessionStorage.removeItem("ack"); }
  me = (await api("/api/me")).data; show(nav(), h("p", "Sessão iniciada. Escolha uma opção."));
}
start();
