import express from "express";
import helmet from "helmet";
import cors from "cors";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import speakeasy from "speakeasy";
import Database from "better-sqlite3";
import crypto from "node:crypto";
import path from "node:path";
import http from "node:http";
import https from "node:https";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { checkKey, encrypt, decrypt, newKeyPair, sign, verify, sha256 } from "./crypto.js";

dotenv.config();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("Define JWT_SECRET com pelo menos 32 caracteres no .env");
}
checkKey();
app.use(helmet());
app.use(cors({ origin: process.env.CORS_ORIGIN || "http://localhost:3000" }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use("/api", rateLimit({ windowMs: 60_000, limit: 100, standardHeaders: true, legacyHeaders: false }));

const DB_FILE = process.env.DB_FILE || path.join(__dirname, "../data/medisafe.sqlite");
fs.mkdirSync(path.dirname(DB_FILE), { recursive: true }); // correção 1: cria a pasta se não existir
const db = new Database(DB_FILE);
// correção 4: limite apertado nas rotas de autenticação (por IP) e bloqueio por conta
app.use(["/api/auth", "/oauth"], rateLimit({ windowMs: 15*60_000, limit: 20, standardHeaders: true, legacyHeaders: false,
  message: { error: "Demasiadas tentativas. Tente mais tarde." } }));
const mfaFails = new Map(); // userId -> { n, until }
const MFA_MAX = 5, MFA_LOCK_MS = 15*60_000;
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL,
 totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS patients (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT, phone TEXT
);
CREATE TABLE IF NOT EXISTS appointments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, patient_id TEXT NOT NULL,
 doctor_id TEXT NOT NULL, starts_at TEXT NOT NULL, specialty TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Por confirmar',
 FOREIGN KEY(patient_id) REFERENCES patients(id),
 FOREIGN KEY(doctor_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS nurse_patients (
 nurse_id TEXT NOT NULL, patient_id TEXT NOT NULL,
 PRIMARY KEY (nurse_id, patient_id),
 FOREIGN KEY(nurse_id) REFERENCES users(id), FOREIGN KEY(patient_id) REFERENCES patients(id)
);
CREATE TABLE IF NOT EXISTS totp_used (
 user_id TEXT NOT NULL, step INTEGER NOT NULL, PRIMARY KEY (user_id, step)
);
CREATE TABLE IF NOT EXISTS clinical (patient_id TEXT PRIMARY KEY, dx_enc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS prescriptions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, patient_id TEXT NOT NULL, doctor_id TEXT NOT NULL,
 text_enc TEXT NOT NULL, created_at TEXT NOT NULL, signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS doctor_keys (user_id TEXT PRIMARY KEY, public_pem TEXT NOT NULL, private_enc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS refresh_tokens (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL, scope TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, detail TEXT NOT NULL, previous_hash TEXT NOT NULL, hash TEXT NOT NULL
);
`);

// Segredo TOTP cifrado em repouso (AES-256-GCM); migra valores antigos em claro
function sealTotp(b32, id) { return "enc:" + encrypt(b32, "totp:" + id); }
function unsealTotp(u) { return u.totp_secret?.startsWith("enc:") ? decrypt(u.totp_secret.slice(4), "totp:" + u.id) : null; }
for (const u of db.prepare("SELECT id,totp_secret FROM users WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE 'enc:%'").all())
  db.prepare("UPDATE users SET totp_secret=? WHERE id=?").run(sealTotp(u.totp_secret,u.id), u.id);
try { db.exec("ALTER TABLE refresh_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT ''"); } catch {} // migração
const roles = ["PACIENTE", "MEDICO", "ENFERMEIRO", "RECECIONISTA", "ADMIN"];
// Scopes OAuth: o token só leva a interseção entre o pedido do cliente e o que o perfil permite (privilégio mínimo)
const ROLE_SCOPES = {
  PACIENTE: ["appointments:read","appointments:write","records:read"],
  MEDICO: ["patients:read","appointments:read","records:read","prescriptions:sign"],
  ENFERMEIRO: ["patients:read","appointments:read","records:read"],
  RECECIONISTA: ["patients:read","appointments:read","appointments:write"],
  ADMIN: ["patients:read","appointments:read","appointments:write","audit:read"],
};
const grantScopes = (role, requested) => {
  const allowed = ROLE_SCOPES[role] || [];
  const asked = typeof requested === "string" && requested.trim() ? requested.trim().split(/\s+/) : allowed;
  return asked.filter(x => allowed.includes(x));
};
function needScope(sc) {
  return (req,res,next) => req.user.scopes.includes(sc) ? next()
    : (audit(req.user.sub,"SCOPE_INSUFICIENTE",sc), res.status(403).json({ error:"insufficient_scope", required:sc }));
}
const seedUsers = [
 ["p1","Ana Ferreira","ana.ferreira@demo.pt","PACIENTE"],
 ["p2","Rui Costa","rui.costa@demo.pt","PACIENTE"],
 ["p3","Sofia Lopes","sofia.lopes@demo.pt","PACIENTE"],
 ["d1","Dra. Marta Silva","marta.silva@medisafe.pt","MEDICO"],
 ["d2","Dr. Tiago Pinheiro","tiago.pinheiro@medisafe.pt","MEDICO"], // sem consultas com os pacientes da Dra. Marta Silva: demonstra o RBAC entre médicos
 ["n1","Enf. Luís Rocha","luis.rocha@medisafe.pt","ENFERMEIRO"],
 ["r1","Carla Nunes","carla.nunes@medisafe.pt","RECECIONISTA"],
 ["s1","Pedro Matos","secops@medisafe.pt","ADMIN"]
];
const insertUser = db.prepare(`INSERT OR IGNORE INTO users(id,name,email,password_hash,role) VALUES(?,?,?,?,?)`);
for (const [id,name,email,role] of seedUsers) {
  insertUser.run(id,name,email,bcrypt.hashSync("Demo#2026", 12),role);
}
const insertPatient = db.prepare("INSERT OR IGNORE INTO patients(id,name,email,phone) VALUES(?,?,?,?)");
[["p1","Ana Ferreira","ana.ferreira@demo.pt","912345678"],
 ["p2","Rui Costa","rui.costa@demo.pt","913222111"],
 ["p3","Sofia Lopes","sofia.lopes@demo.pt","914765432"],
 ["p4","Bruno Tavares","bruno.tavares@demo.pt","915876543"]] // só com consulta marcada com o Dr. Tiago Pinheiro (d2)
.forEach(p => insertPatient.run(...p));
// Dados clínicos cifrados em repouso (AES-256-GCM) e par de chaves RSA por médico (privada cifrada)
const putDx = db.prepare("INSERT OR IGNORE INTO clinical(patient_id,dx_enc) VALUES(?,?)");
[["p1",["Hipertensão arterial ligeira"]],["p2",["Dislipidemia"]],["p3",["Dermatite atópica"]],["p4",["Enxaqueca crónica"]]]
  .forEach(([id,dx]) => putDx.run(id, encrypt(JSON.stringify(dx), "dx:"+id)));
for (const u of db.prepare("SELECT id FROM users WHERE role='MEDICO'").all()) {
  if (!db.prepare("SELECT 1 FROM doctor_keys WHERE user_id=?").get(u.id)) {
    const k = newKeyPair();
    db.prepare("INSERT INTO doctor_keys VALUES(?,?,?)").run(u.id, k.publicKey, encrypt(k.privateKey, "key:"+u.id));
  }
}
const assignNurse = db.prepare("INSERT OR IGNORE INTO nurse_patients(nurse_id,patient_id) VALUES(?,?)");
assignNurse.run("n1","p1"); assignNurse.run("n1","p2"); // correção 3: pacientes atribuídos ao enfermeiro
const count = db.prepare("SELECT COUNT(*) AS n FROM appointments").get().n;
if (!count) {
  const add = db.prepare("INSERT INTO appointments(patient_id,doctor_id,starts_at,specialty,status) VALUES(?,?,?,?,?)");
  add.run("p1","d1","2026-12-16T10:30","Cardiologia","Confirmada");
  add.run("p2","d1","2026-12-16T11:15","Cardiologia","Por confirmar");
  add.run("p3","d1","2026-12-17T09:00","Dermatologia","Por confirmar");
  add.run("p4","d2","2026-12-18T15:00","Neurologia","Confirmada"); // Bruno Tavares só tem consulta com o Dr. Tiago Pinheiro
}

function audit(actor, action, detail="") {
  const previous = db.prepare("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").get()?.hash || "0".repeat(64);
  const at = new Date().toISOString();
  const hash = crypto.createHash("sha256").update([previous,at,actor,action,detail].join("|")).digest("hex");
  db.prepare("INSERT INTO audit(at,actor,action,detail,previous_hash,hash) VALUES(?,?,?,?,?,?)")
    .run(at,actor,action,String(detail).slice(0,500),previous,hash);
}
function auth(req,res,next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i,"");
  try { req.user = jwt.verify(token, JWT_SECRET, { algorithms:["HS256"], issuer:"medisafe-api", audience:"medisafe-client" });
    req.user.scopes = String(req.user.scope || "").split(" ").filter(Boolean); next(); }
  catch { return res.status(401).json({ error:"Token ausente, inválido ou expirado." }); }
}
function allow(...allowed) {
  return (req,res,next) => allowed.includes(req.user.role)
    ? next() : res.status(403).json({ error:"Acesso negado para este perfil." });
}
function canSeePatient(user, patientId) {
  if (user.role === "ADMIN" || user.role === "RECECIONISTA") return true;
  if (user.role === "PACIENTE") return user.sub === patientId;
  if (user.role === "ENFERMEIRO")
    return !!db.prepare("SELECT 1 FROM nurse_patients WHERE nurse_id=? AND patient_id=?").get(user.sub,patientId);
  return !!db.prepare("SELECT 1 FROM appointments WHERE doctor_id=? AND patient_id=?").get(user.sub,patientId);
}
app.get("/api/health", (_req,res) => res.json({ status:"ok", service:"MediSafe API" }));

// Primeiro passo: credenciais. A resposta nunca inclui a palavra-passe.
app.post("/api/auth/login", async (req,res) => {
  const { email, password } = req.body || {};
  if (typeof email !== "string" || typeof password !== "string") return res.status(400).json({error:"Email e palavra-passe são obrigatórios."});
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(email.toLowerCase().trim());
  if (!user || !(await bcrypt.compare(password,user.password_hash))) {
    audit("anonimo","LOGIN_FALHADO",email); return res.status(401).json({error:"Credenciais inválidas."});
  }
  if (!user.totp_enabled) {
    const secret = speakeasy.generateSecret({ name:`MediSafe (${user.email})` });
    db.prepare("UPDATE users SET totp_secret=? WHERE id=?").run(sealTotp(secret.base32,user.id),user.id);
    audit(user.id,"MFA_CONFIGURACAO_INICIADA");
    return res.json({ mfaSetupRequired:true, secret:secret.base32, otpauthUrl:secret.otpauth_url,
      message:"Adicione a chave à aplicação autenticadora e valide um código TOTP." });
  }
  return res.json({ mfaRequired:true, userId:user.id });
});

// Ativa MFA validando um código TOTP real da aplicação autenticadora.
function checkMfa(user, token) {
  const id = user.id, f = mfaFails.get(id);
  if (f && f.until > Date.now()) { audit(id,"MFA_CONTA_BLOQUEADA"); return "locked"; }
  const ts = unsealTotp(user);
  const d = ts && typeof token === "string"
    ? speakeasy.totp.verifyDelta({ secret:ts, encoding:"base32", token, window:1 }) : undefined;
  const step = d ? Math.floor(Date.now()/30000) + d.delta : null;
  const reused = step !== null && db.prepare("SELECT 1 FROM totp_used WHERE user_id=? AND step=?").get(id,step);
  if (!d || reused) {
    const n = (f?.n || 0) + 1;
    mfaFails.set(id, { n, until: n >= MFA_MAX ? Date.now()+MFA_LOCK_MS : 0 });
    audit(id, reused ? "MFA_CODIGO_REUTILIZADO" : "MFA_FALHADO"); return "invalid";
  }
  mfaFails.delete(id);
  db.prepare("INSERT INTO totp_used(user_id,step) VALUES(?,?)").run(id,step);
  db.prepare("UPDATE users SET totp_enabled=1 WHERE id=?").run(id);
  return "ok";
}
const accessToken = (u, scope = ROLE_SCOPES[u.role].join(" ")) => jwt.sign({ sub:u.id, role:u.role, name:u.name, scope }, JWT_SECRET,
  { algorithm:"HS256", expiresIn:"15m", issuer:"medisafe-api", audience:"medisafe-client" });
app.post("/api/auth/verify-mfa", (req,res) => {
  const { userId, token } = req.body || {};
  const user = typeof userId === "string" ? db.prepare("SELECT * FROM users WHERE id=?").get(userId) : null;
  const r = user ? checkMfa(user, token) : "invalid";
  if (r === "locked") return res.status(429).json({error:"Conta temporariamente bloqueada."});
  if (r !== "ok") return res.status(401).json({error:"Código MFA inválido."});
  audit(user.id,"LOGIN_OK");
  res.json({ accessToken:accessToken(user), tokenType:"Bearer", expiresIn:900, user:{ id:user.id, name:user.name, email:user.email, role:user.role } });
});

// ===== OAuth 2.0: Authorization Code + PKCE (S256) + refresh token com rotação =====
const ORIGIN = process.env.CORS_ORIGIN || "http://localhost:3000";
const CLIENTS = { "medisafe-web": { redirectUris: [ORIGIN + "/"] } }; // cliente público: sem segredo, PKCE obrigatório
const codes = new Map(); // code -> { userId, clientId, redirectUri, challenge, exp } (uso único, 60 s)
const b64url = (b) => b.toString("base64url");
function issueTokens(user, scope) {
  const refresh = b64url(crypto.randomBytes(32));
  db.prepare("INSERT INTO refresh_tokens(hash,user_id,expires,scope) VALUES(?,?,?,?)").run(sha256(refresh), user.id, Date.now() + 7*864e5, scope);
  return { access_token: accessToken(user, scope), token_type:"Bearer", expires_in:900, scope, refresh_token: refresh };
}
app.get("/oauth/authorize", (_req,res) => res.sendFile(path.join(__dirname,"../public/authorize.html")));
app.post("/oauth/authorize", async (req,res) => {
  const { client_id, redirect_uri, code_challenge, code_challenge_method, response_type, state, email, password, totp, scope } = req.body || {};
  const client = CLIENTS[client_id];
  if (!client || !client.redirectUris.includes(redirect_uri)) return res.status(400).json({error:"invalid_client"});
  if (response_type !== "code" || code_challenge_method !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(code_challenge || ""))
    return res.status(400).json({error:"invalid_request"});
  const user = typeof email === "string" && typeof password === "string"
    ? db.prepare("SELECT * FROM users WHERE email=?").get(email.toLowerCase().trim()) : null;
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    audit("anonimo","LOGIN_FALHADO",String(email)); return res.status(401).json({error:"Credenciais inválidas."});
  }
  if (!totp) {
    if (user.totp_enabled) return res.json({ mfaRequired:true });
    const secret = speakeasy.generateSecret({ name:`MediSafe (${user.email})` });
    db.prepare("UPDATE users SET totp_secret=? WHERE id=?").run(sealTotp(secret.base32,user.id), user.id);
    audit(user.id,"MFA_CONFIGURACAO_INICIADA");
    return res.json({ mfaSetupRequired:true, secret:secret.base32 });
  }
  const r = checkMfa(user, String(totp));
  if (r === "locked") return res.status(429).json({error:"Conta temporariamente bloqueada."});
  if (r !== "ok") return res.status(401).json({error:"Código MFA inválido."});
  const code = b64url(crypto.randomBytes(32));
  codes.set(code, { userId:user.id, clientId:client_id, redirectUri:redirect_uri, challenge:code_challenge, scope:grantScopes(user.role, scope).join(" "), exp:Date.now()+60_000 });
  audit(user.id,"OAUTH_CODE_EMITIDO");
  const u = new URL(redirect_uri); u.searchParams.set("code", code); if (state) u.searchParams.set("state", String(state));
  res.json({ redirect: u.toString() });
});
app.post("/oauth/token", (req,res) => {
  const { grant_type, code, code_verifier, client_id, redirect_uri, refresh_token } = req.body || {};
  const bad = (e) => res.status(400).json({ error:e });
  if (grant_type === "authorization_code") {
    const c = codes.get(code); codes.delete(code); // uso único
    if (!c || c.exp < Date.now() || c.clientId !== client_id || c.redirectUri !== redirect_uri) return bad("invalid_grant");
    if (typeof code_verifier !== "string" || !/^[A-Za-z0-9._~-]{43,128}$/.test(code_verifier)) return bad("invalid_grant");
    const calc = Buffer.from(b64url(crypto.createHash("sha256").update(code_verifier).digest()));
    if (calc.length !== c.challenge.length || !crypto.timingSafeEqual(calc, Buffer.from(c.challenge))) { audit(c.userId,"OAUTH_PKCE_FALHADO"); return bad("invalid_grant"); }
    const user = db.prepare("SELECT * FROM users WHERE id=?").get(c.userId);
    audit(user.id,"LOGIN_OK_OAUTH"); return res.json(issueTokens(user, c.scope));
  }
  if (grant_type === "refresh_token" && typeof refresh_token === "string") {
    const h = sha256(refresh_token), row = db.prepare("SELECT * FROM refresh_tokens WHERE hash=?").get(h);
    db.prepare("DELETE FROM refresh_tokens WHERE hash=?").run(h); // rotação: cada refresh token só serve uma vez
    if (!row || row.expires < Date.now()) return bad("invalid_grant");
    audit(row.user_id,"OAUTH_REFRESH"); return res.json(issueTokens(db.prepare("SELECT * FROM users WHERE id=?").get(row.user_id), row.scope));
  }
  bad("unsupported_grant_type");
});

// ===== Dados clínicos cifrados e receitas com assinatura RSA =====
const CLINICAL = ["PACIENTE","MEDICO","ENFERMEIRO"]; // rececionista e admin só vêem metadados
function clinicalGuard(req,res,next) {
  if (!CLINICAL.includes(req.user.role) || !canSeePatient(req.user, req.params.id)) {
    audit(req.user.sub,"ACESSO_NEGADO_CLINICO",req.params.id); return res.status(403).json({error:"Não tem acesso aos dados clínicos."});
  } next();
}
const rxPayload = (r, text) => [r.patient_id, r.doctor_id, r.created_at, text].join("|");
// Decifra com segurança: se o registo foi alterado por fora da aplicação (ciphertext ou AAD
// já não batem certo), o AES-GCM rejeita-o em vez de devolver dados — aqui isso vira um aviso
// em vez de um erro 500, para a demonstração de integridade mostrar o resultado com clareza.
function safeDecrypt(ciphertext, aad) {
  try { return { ok:true, value: decrypt(ciphertext, aad) }; }
  catch { return { ok:false, value: null }; }
}
app.get("/api/patients/:id/record", auth, needScope("records:read"), clinicalGuard, (req,res) => {
  const id = req.params.id, row = db.prepare("SELECT dx_enc FROM clinical WHERE patient_id=?").get(id);
  const prescriptions = db.prepare("SELECT * FROM prescriptions WHERE patient_id=? ORDER BY id").all(id)
    .map(r => { const d = safeDecrypt(r.text_enc, "rx:"+id);
      return { id:r.id, doctorId:r.doctor_id, createdAt:r.created_at,
        text: d.ok ? d.value : null, corrupted: !d.ok, signature:r.signature.slice(0,24)+"…" }; });
  const dx = row ? safeDecrypt(row.dx_enc, "dx:"+id) : { ok:true, value:"[]" };
  audit(req.user.sub,"CONSULTAR_PRONTUARIO",id);
  if (!dx.ok) audit(req.user.sub,"REGISTO_CLINICO_CORROMPIDO",id);
  res.json({ patientId:id, diagnoses: dx.ok ? JSON.parse(dx.value) : [], diagnosesCorrupted: !dx.ok, prescriptions });
});
app.post("/api/patients/:id/prescriptions", auth, needScope("prescriptions:sign"), allow("MEDICO"), clinicalGuard, (req,res) => {
  const text = req.body?.text;
  if (typeof text !== "string" || text.length < 3 || text.length > 500) return res.status(400).json({error:"Texto da receita inválido."});
  const id = req.params.id, k = db.prepare("SELECT * FROM doctor_keys WHERE user_id=?").get(req.user.sub);
  const r = { patient_id:id, doctor_id:req.user.sub, created_at:new Date().toISOString() };
  const signature = sign(rxPayload(r,text), decrypt(k.private_enc,"key:"+req.user.sub));
  const out = db.prepare("INSERT INTO prescriptions(patient_id,doctor_id,text_enc,created_at,signature) VALUES(?,?,?,?,?)")
    .run(id, r.doctor_id, encrypt(text,"rx:"+id), r.created_at, signature);
  audit(req.user.sub,"RECEITA_ASSINADA",`${id}#${out.lastInsertRowid}`);
  res.status(201).json({ id:out.lastInsertRowid, signed:true });
});
app.get("/api/prescriptions/:rid/verify", auth, needScope("records:read"), (req,res) => {
  const r = db.prepare("SELECT * FROM prescriptions WHERE id=?").get(req.params.rid);
  if (!r || !CLINICAL.includes(req.user.role) || !canSeePatient(req.user, r.patient_id)) return res.status(404).json({error:"Receita não encontrada."});
  const d = safeDecrypt(r.text_enc, "rx:"+r.patient_id);
  const pub = db.prepare("SELECT public_pem FROM doctor_keys WHERE user_id=?").get(r.doctor_id).public_pem;
  // Um ciphertext alterado por fora da aplicação já falha aqui na cifragem (GCM), antes mesmo
  // de chegar à assinatura: reportamos isso como adulteração, não como assinatura "válida" ou erro de servidor.
  if (!d.ok) { audit(req.user.sub,"RECEITA_CORROMPIDA",String(r.id)); return res.json({ valid:false, corrupted:true, algorithm:"RSA-PSS SHA-256 (3072 bits)" }); }
  const valid = verify(rxPayload(r,d.value), r.signature, pub);
  audit(req.user.sub,"ASSINATURA_VERIFICADA",`${r.id}:${valid}`); res.json({ valid, algorithm:"RSA-PSS SHA-256 (3072 bits)" });
});

app.post("/api/privacy-ack", auth, (req,res) => { audit(req.user.sub,"AVISO_PRIVACIDADE_LIDO"); res.json({ok:true}); });
app.get("/api/me", auth, (req,res) => res.json({ id:req.user.sub, role:req.user.role, name:req.user.name }));
app.get("/api/patients", auth, needScope("patients:read"), allow("MEDICO","ENFERMEIRO","RECECIONISTA","ADMIN"), (req,res) => {
  const rows = db.prepare("SELECT id,name,email,phone FROM patients ORDER BY name").all()
    .filter(p => canSeePatient(req.user,p.id));
  audit(req.user.sub,"LISTAR_PACIENTES",String(rows.length));
  res.json(rows);
});
app.get("/api/patients/:id", auth, needScope("patients:read"), (req,res) => {
  if (!canSeePatient(req.user,req.params.id)) {
    audit(req.user.sub,"ACESSO_NEGADO_EHR",req.params.id); return res.status(403).json({error:"Não tem acesso a este prontuário."});
  }
  const p = db.prepare("SELECT id,name,email,phone FROM patients WHERE id=?").get(req.params.id);
  if (!p) return res.status(404).json({error:"Paciente não encontrado."});
  audit(req.user.sub,"CONSULTAR_EHR",p.id); res.json(p);
});
app.get("/api/appointments", auth, needScope("appointments:read"), (req,res) => {
  let rows;
  if (req.user.role === "ADMIN" || req.user.role === "RECECIONISTA")
    rows = db.prepare("SELECT a.*,p.name AS patient_name,u.name AS doctor_name FROM appointments a JOIN patients p ON p.id=a.patient_id JOIN users u ON u.id=a.doctor_id ORDER BY starts_at").all();
  else if (req.user.role === "PACIENTE")
    rows = db.prepare("SELECT a.*,p.name AS patient_name,u.name AS doctor_name FROM appointments a JOIN patients p ON p.id=a.patient_id JOIN users u ON u.id=a.doctor_id WHERE patient_id=? ORDER BY starts_at").all(req.user.sub);
  else if (req.user.role === "ENFERMEIRO")
    // Corrigido: o enfermeiro não aparece como doctor_id; vê as consultas dos pacientes que lhe estão atribuídos (nurse_patients).
    rows = db.prepare("SELECT a.*,p.name AS patient_name,u.name AS doctor_name FROM appointments a JOIN patients p ON p.id=a.patient_id JOIN users u ON u.id=a.doctor_id WHERE a.patient_id IN (SELECT patient_id FROM nurse_patients WHERE nurse_id=?) ORDER BY starts_at").all(req.user.sub);
  else
    rows = db.prepare("SELECT a.*,p.name AS patient_name,u.name AS doctor_name FROM appointments a JOIN patients p ON p.id=a.patient_id JOIN users u ON u.id=a.doctor_id WHERE doctor_id=? ORDER BY starts_at").all(req.user.sub);
  audit(req.user.sub,"LISTAR_CONSULTAS",String(rows.length)); res.json(rows);
});
app.post("/api/appointments", auth, needScope("appointments:write"), allow("PACIENTE","RECECIONISTA"), (req,res) => {
  const { patientId, doctorId, startsAt, specialty } = req.body || {};
  const patient = req.user.role === "PACIENTE" ? req.user.sub : patientId;
  if (!patient || !doctorId || !startsAt || !specialty ||
      !db.prepare("SELECT 1 FROM patients WHERE id=?").get(patient) ||
      !db.prepare("SELECT 1 FROM users WHERE id=? AND role='MEDICO'").get(doctorId)) {
    return res.status(400).json({error:"Dados da consulta inválidos."});
  }
  const result = db.prepare("INSERT INTO appointments(patient_id,doctor_id,starts_at,specialty) VALUES(?,?,?,?)")
    .run(patient,doctorId,startsAt,specialty);
  audit(req.user.sub,"CONSULTA_MARCADA",String(result.lastInsertRowid));
  res.status(201).json({id:result.lastInsertRowid,patientId:patient,doctorId,startsAt,specialty,status:"Por confirmar"});
});
app.patch("/api/appointments/:id/confirm", auth, needScope("appointments:write"), allow("RECECIONISTA","ADMIN"), (req,res) => {
  const result = db.prepare("UPDATE appointments SET status='Confirmada' WHERE id=?").run(req.params.id);
  if (!result.changes) return res.status(404).json({error:"Consulta não encontrada."});
  audit(req.user.sub,"CONSULTA_CONFIRMADA",req.params.id); res.json({id:Number(req.params.id),status:"Confirmada"});
});
app.get("/api/audit", auth, needScope("audit:read"), allow("ADMIN"), (_req,res) => {
  res.json(db.prepare("SELECT id,at,actor,action,detail,previous_hash,hash FROM audit ORDER BY id DESC LIMIT 200").all());
});
app.get("/api/audit/verify", auth, needScope("audit:read"), allow("ADMIN"), (_req,res) => {
  const entries = db.prepare("SELECT * FROM audit ORDER BY id ASC").all();
  let previous = "0".repeat(64), valid = true;
  for (const e of entries) {
    const expected = crypto.createHash("sha256").update([previous,e.at,e.actor,e.action,e.detail].join("|")).digest("hex");
    if (e.previous_hash !== previous || e.hash !== expected) { valid=false; break; }
    previous=e.hash;
  }
  res.json({valid,entries:entries.length});
});

app.use(express.static(path.join(__dirname,"../public")));
app.use((err,_req,res,_next) => {
  console.error(err); res.status(500).json({error:"Erro interno do servidor."});
});
const tls = process.env.TLS_KEY && process.env.TLS_CERT;
const server = tls ? https.createServer({ key: fs.readFileSync(process.env.TLS_KEY), cert: fs.readFileSync(process.env.TLS_CERT), minVersion: "TLSv1.3" }, app)
                   : http.createServer(app);
server.listen(PORT, () => console.log(`MediSafe API disponível em ${tls ? "https" : "http"}://localhost:${PORT}`));
