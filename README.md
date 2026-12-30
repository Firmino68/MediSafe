# MediSafe — API REST (protótipo académico)

## Requisitos
- Node.js 20 ou superior
- npm

## Instalação e execução
1. Copiar `.env.example` para `.env`.
2. Substituir `JWT_SECRET` por um segredo aleatório forte e `DATA_KEY` por `openssl rand -hex 32` (não os publicar).
   Abrir `http://localhost:3000/` para usar a aplicação (login via OAuth 2.0 + PKCE).
3. No terminal, dentro desta pasta:
   ```bash
   npm install
   npm start
   ```
4. Abrir `http://localhost:3000/api/health`.

## Contas de demonstração
Todas usam inicialmente a palavra-passe `Demo#2026`:
- ana.ferreira@demo.pt — PACIENTE
- marta.silva@medisafe.pt — MEDICO
- luis.rocha@medisafe.pt — ENFERMEIRO
- carla.nunes@medisafe.pt — RECECIONISTA
- secops@medisafe.pt — ADMIN

## Fluxo MFA
1. `POST /api/auth/login` com `{"email":"...","password":"Demo#2026"}`.
2. Na primeira autenticação, a API devolve `secret` e `otpauthUrl`. Registar a chave numa aplicação TOTP (ex.: Aegis ou Google Authenticator).
3. Gerar um código de seis dígitos e chamar `POST /api/auth/verify-mfa` com `{"userId":"p1","token":"123456"}`.
4. A API devolve um JWT HS256 com validade de 15 minutos. Nas restantes sessões, o login pede apenas o código TOTP.

## Endpoints principais
| Método | Endpoint | Acesso |
|---|---|---|
| GET | `/api/health` | Público |
| POST | `/api/auth/login` | Público |
| POST | `/api/auth/verify-mfa` | Público, exige TOTP |
| GET | `/api/me` | Autenticado |
| GET | `/api/patients` | Médico, enfermeiro, rececionista, admin |
| GET | `/api/patients/:id` | Acesso limitado por papel/atribuição |
| GET | `/api/appointments` | Autenticado, filtrado por papel |
| POST | `/api/appointments` | Paciente ou rececionista |
| PATCH | `/api/appointments/:id/confirm` | Rececionista ou admin |
| GET | `/api/audit` | Admin |
| GET | `/api/audit/verify` | Admin |

## Teste rápido com curl
```bash
curl http://localhost:3000/api/health
curl -X POST http://localhost:3000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"ana.ferreira@demo.pt","password":"Demo#2026"}'
```

## Segurança e limitações
- Palavras-passe armazenadas com bcrypt; JWT assinado com HS256; MFA TOTP real.
- RBAC aplicado no backend (não apenas esconder menus no browser).
- SQLite persiste os dados localmente; auditoria SHA-256 encadeada e persistida.
- Helmet, limitação de pedidos e validação básica de entradas.
- **É um protótipo académico, não um sistema clínico pronto para produção.**
- A auditoria encadeada deteta alterações na cadeia, mas não impede um administrador do servidor de reescrever a base de dados e recalcular hashes. Para produção, usar armazenamento append-only/externo e gestão de chaves.
- A primeira resposta de configuração MFA mostra a chave secreta para inscrição; proteger esse fluxo e exigir confirmação/recuperação MFA adequada antes de uso real.
- Não há ainda cifragem de dados clínicos em repouso, TLS de produção, recuperação de conta, gestão de sessões/dispositivos, consentimentos completos nem integração com o HTML original.
- Remover as credenciais de demonstração e trocar todos os segredos antes de qualquer publicação.

## Correções aplicadas (v1.1)
- A pasta `data/` é criada automaticamente no arranque.
- O JWT é validado com `issuer` e `audience`; tokens sem eles são rejeitados.
- O enfermeiro só vê pacientes atribuídos (tabela `nurse_patients`).
- MFA: limite de 20 pedidos/15 min por IP em `/api/auth`, bloqueio de 15 min por conta após 5 falhas e códigos TOTP de uso único.
- Limitação: o bloqueio por conta está em memória e perde-se ao reiniciar o servidor.

## Novidades (v1.2)
- **OAuth 2.0 Authorization Code + PKCE (S256)**: `GET/POST /oauth/authorize`, `POST /oauth/token` (code de uso único com 60 s; refresh token com rotação, guardado só como hash).
- **AES-256-GCM em repouso**: diagnósticos e texto das receitas cifrados com IV aleatório por registo e AAD ligado ao paciente (`src/crypto.js`).
- **Receitas assinadas com RSA-PSS (3072 bits / SHA-256)**: a chave privada de cada médico fica cifrada na base de dados. `POST /api/patients/:id/prescriptions` e `GET /api/prescriptions/:id/verify`.
- **Dados clínicos só para paciente (o próprio), médico e enfermeiro atribuídos**; rececionista e admin recebem 403.
- **Front-end** em `public/` ligado à API (sem scripts inline, token só em memória).
- Limitações: `DATA_KEY` no `.env` (em produção usar KMS/HSM); o ecrã de login do servidor de autorização partilha a origem da aplicação; sem TLS nem consentimentos RGPD completos; videochamada e chat não incluídos.

## Novidades (v1.3)
- O segredo TOTP é cifrado em repouso (AES-256-GCM, prefixo `enc:`); valores antigos em claro são migrados no arranque.
- Aviso de privacidade (RGPD) antes do login; a leitura fica registada na auditoria (`POST /api/privacy-ack`).
- HTTPS opcional com TLS 1.3 mínimo: `sh scripts/gen-cert.sh`, depois definir `PORT`, `CORS_ORIGIN`, `TLS_KEY` e `TLS_CERT` no `.env`. O servidor envia HSTS.
- Limitação: o certificado de demonstração é autoassinado; em produção usar uma AC reconhecida.

## Novidades (v1.4)
- `better-sqlite3` atualizado para a v12, que traz binários prontos para Node 24 no Windows (a v11 tentava compilar e falhava sem Visual Studio).
- Se o `npm install` falhar com EPERM: apagar a pasta `node_modules`, mover o projeto para fora de `Downloads` (por exemplo `C:\medisafe-api`) e repetir.

## Novidades (v1.5)
- **Scopes OAuth 2.0 no JWT** (`scope` no token e na resposta de `/oauth/token`): `patients:read`, `appointments:read`, `appointments:write`, `records:read`, `prescriptions:sign`, `audit:read`.
- O token só recebe a interseção entre os scopes pedidos e os do perfil (privilégio mínimo). Cada rota exige o seu scope, além da verificação de perfil; sem scope a API responde `403 insufficient_scope`.
- O backend valida assinatura, algoritmo (HS256), `iss`, `aud`, `exp` e `scope`.

## Novidades (v1.6)
- **Corrigido:** alterar o `text_enc` ou o `dx_enc` diretamente na base de dados já não causa "Erro interno do servidor" (500). O AES-256-GCM deteta a adulteração ao decifrar (falha de autenticação) e a API devolve agora, de forma controlada: no prontuário, a receita aparece marcada como "⚠ Registo corrompido"; em `/api/prescriptions/:id/verify`, a resposta passa a `{ valid:false, corrupted:true }` em vez de rebentar.
- O front-end mostra um aviso "⚠ Registo corrompido" distinto de "❌ Assinatura INVÁLIDA" (a primeira significa que nem foi possível decifrar; a segunda, que decifrou mas a assinatura não bate certo — por exemplo, se só a assinatura isolada for alterada).
- O ecrã de **"Acesso negado"** (rececionista a tentar ver um prontuário, scope insuficiente, etc.) passou a um cartão vermelho com 🚫, mais visível do que o texto simples anterior.
- **Como saber a quem cada médico/enfermeiro está atribuído:** tabela `appointments` (coluna `doctor_id`, `patient_id`) e tabela `nurse_patients`. No protótipo: a Dra. Marta Silva (d1) está associada a p1, p2 e p3 (consultas); o Enf. Luís Rocha (n1) está atribuído a p1 e p2.

## Novidades (v1.7)
- Acrescentado um segundo médico, **Dr. Tiago Pinheiro** (tiago.pinheiro@medisafe.pt, Demo#2026), e um quarto paciente, **Bruno Tavares** (p4), com consulta marcada apenas com o Dr. Tiago Pinheiro.
- Isto permite demonstrar o RBAC entre médicos: a Dra. Marta Silva (d1) recebe 403 ao tentar o prontuário do Bruno (p4), e o Dr. Tiago Pinheiro (d2) recebe 403 ao tentar os prontuários de Ana, Rui ou Sofia, que são só da Dra. Marta Silva. Testado.

## Novidades (v1.8)
- **Corrigido:** quando uma receita vem "corrompida" (ciphertext alterado fora da aplicação), o botão "Verificar assinatura RSA" volta a aparecer junto do aviso, em vez de desaparecer. Antes, o front-end escondia o botão nesse caso e só mostrava o aviso; agora dá para clicar e confirmar, de forma independente, que o endpoint `/api/prescriptions/:id/verify` também deteta a adulteração (`{valid:false, corrupted:true}`).

## Novidades (v1.9)
- **Corrigido:** o enfermeiro via sempre a lista de consultas vazia. A consulta filtrava por `doctor_id = utilizador`, mas o enfermeiro nunca aparece como `doctor_id` (só médicos). Agora, para o perfil ENFERMEIRO, a lista mostra as consultas dos pacientes atribuídos (tabela `nurse_patients`). Testado: o Enf. Luís Rocha passa a ver as consultas de Ana Ferreira e Rui Costa.
- **Nota sobre assinar receitas:** o enfermeiro não tem, de propósito, o botão "Assinar com RSA" nem o formulário "Nova receita" — só o perfil MEDICO pode assinar (RBAC do Módulo 4). Isto não é um erro, é a regra de privilégio mínimo.

## Novidades (v1.10)
- Rui Costa e Sofia Lopes passam a ter conta de login (antes só existiam como registos clínicos, sem poder entrar no sistema).
- **rui.costa@demo.pt** e **sofia.lopes@demo.pt**, ambas com a password `Demo#2026`. Testado: cada um vê só o seu próprio prontuário (200) e recebe 403 ao tentar o de outro paciente.
