# MediSafe

O MediSafe é um projeto académico de uma plataforma de telemedicina, desenvolvido com Node.js e Express.

O objetivo é simular a gestão de uma unidade de saúde, com diferentes tipos de utilizadores e regras de acesso à informação clínica. O projeto foi desenvolvido para explorar aspetos como autenticação, proteção de dados e segurança na comunicação entre a aplicação e a API.

## Funcionalidades

- Autenticação de utilizadores com verificação MFA.
- Autorização de acesso de acordo com o perfil de cada utilizador.
- Gestão de pacientes e consultas.
- Registo de atividades numa trilha de auditoria.
- Proteção dos dados clínicos através de cifragem AES-256-GCM.
- Assinatura e verificação de receitas com RSA.
- Autenticação OAuth 2.0 com PKCE.
- Suporte opcional para HTTPS em ambiente de demonstração.

## Tecnologias utilizadas

- Node.js
- Express
- SQLite
- JavaScript
- HTML e CSS
- JWT e OAuth 2.0
- AES-256-GCM e RSA-PSS
- TOTP para autenticação MFA

## Como executar o projeto

É necessário ter o Node.js 20 ou superior e o npm instalados.

1. Clonar o repositório:

   ```bash
   git clone https://github.com/Firmino68/MediSafe.git
   cd MediSafe
   ```

2. Instalar as dependências:

   ```bash
   npm install
   ```

3. Criar o ficheiro de configuração `.env` a partir do exemplo:

   ```bash
   cp .env.example .env
   ```

   No Windows PowerShell, também podes usar:

   ```powershell
   Copy-Item .env.example .env
   ```

4. Abrir o ficheiro `.env` e definir os valores de `JWT_SECRET` e `DATA_KEY`. Para gerar os valores, pode ser utilizado o OpenSSL:

   ```bash
   openssl rand -hex 32
   ```

5. Iniciar a aplicação:

   ```bash
   npm start
   ```

Depois de iniciar o servidor, a aplicação fica disponível em:

- Aplicação: http://localhost:3000/
- Verificação da API: http://localhost:3000/api/health

## Segurança

A segurança foi uma das áreas trabalhadas durante o desenvolvimento. Foram implementados mecanismos de autenticação, controlo de acessos por perfil, cifragem de informação clínica e verificação de assinaturas digitais.

A aplicação inclui também uma trilha de auditoria para registar operações e permitir verificar a integridade dos registos.

## Limitações

O MediSafe é um protótipo académico e não deve ser utilizado para gerir dados clínicos reais.

Ainda existem aspetos que necessitam de desenvolvimento e validação antes de qualquer utilização em contexto real, nomeadamente a gestão de chaves, a proteção dos dados em produção, os mecanismos de recuperação de conta e o cumprimento integral dos requisitos legais aplicáveis.

## Autor

Projeto desenvolvido no âmbito de um trabalho académico.