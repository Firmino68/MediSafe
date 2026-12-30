const q = Object.fromEntries(new URLSearchParams(location.search));
const f = document.getElementById("f"), msg = document.getElementById("msg");
f.addEventListener("submit", async (e) => {
  e.preventDefault(); msg.textContent = "";
  const body = { ...q, ...Object.fromEntries(new FormData(f)) };
  const r = await fetch("/oauth/authorize", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const d = await r.json();
  if (d.redirect) return (location.href = d.redirect);
  if (d.mfaSetupRequired) document.getElementById("setup").textContent = "Registe esta chave na app autenticadora: " + d.secret;
  if (d.mfaSetupRequired || d.mfaRequired) { document.getElementById("mfa").hidden = false; f.totp.required = true; f.totp.focus(); return; }
  msg.textContent = d.error || "Erro.";
});
