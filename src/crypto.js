import crypto from "node:crypto";
const key = () => Buffer.from(process.env.DATA_KEY || "", "hex");
export function checkKey() {
  if (key().length !== 32) throw new Error("DATA_KEY deve ter 64 caracteres hexadecimais (32 bytes). Gerar: openssl rand -hex 32");
}
// AES-256-GCM: IV aleatório de 12 bytes por cifragem; guardado como iv | tag | texto cifrado.
// O AAD liga o texto cifrado ao registo (impede trocar blobs entre pacientes).
export function encrypt(text, aad = "") {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv("aes-256-gcm", key(), iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(text, "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64");
}
export function decrypt(b64, aad = "") {
  const b = Buffer.from(b64, "base64"), d = crypto.createDecipheriv("aes-256-gcm", key(), b.subarray(0, 12));
  d.setAAD(Buffer.from(aad)); d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8");
}
export const newKeyPair = () => crypto.generateKeyPairSync("rsa", { modulusLength: 3072,
  publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
const pss = { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
export const sign = (data, priv) => crypto.sign("sha256", Buffer.from(data), { key: priv, ...pss }).toString("base64");
export const verify = (data, sig, pub) => crypto.verify("sha256", Buffer.from(data), { key: pub, ...pss }, Buffer.from(sig, "base64"));
export const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");
