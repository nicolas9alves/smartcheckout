#pragma once

// Copie este arquivo para config.h (ignorado pelo git) e preencha.
#define WIFI_SSID "NOME_DA_REDE"
#define WIFI_PASSWORD "SENHA_DA_REDE"

#define SERVER_URL "https://SEU-DOMINIO/api/scan"

// Mesmo valor de ESP32_DEVICE_TOKEN no servidor.
#define DEVICE_TOKEN "TOKEN_DO_TERMINAL"

// true apenas para testar em rede local com http://
#define ALLOW_HTTP_LOCAL false

// Certificado raiz do servidor. Sem ele, o firmware recusa HTTPS.
#define ROOT_CA_CONFIGURED false

static const char ROOT_CA[] PROGMEM = R"EOF(
-----BEGIN CERTIFICATE-----
COLE_AQUI_O_CERTIFICADO_RAIZ
-----END CERTIFICATE-----
)EOF";
