#!/bin/sh
# Certificado autoassinado para a demonstração de HTTPS (usar uma AC reconhecida em produção)
mkdir -p certs
openssl req -x509 -newkey rsa:3072 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
echo "Gerado em certs/. No .env: PORT=3443, CORS_ORIGIN=https://localhost:3443, TLS_KEY=./certs/key.pem, TLS_CERT=./certs/cert.pem"
