#include <WiFi.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <SPI.h>
#include <MFRC522.h>

#include "config.h"

// ================================
// PINOS
// ================================

#define SS_PIN 5
#define RST_PIN 21

#define LED_VERDE 16
#define LED_VERMELHO 17
#define BUZZER_PIN 22

MFRC522 mfrc522(SS_PIN, RST_PIN);

// ================================
// CONFIGURAÇÕES
// ================================

const char* FIRMWARE_VERSION = "8.0-deploy";
const char* TERMINAL_ID = "esp32-01";

const unsigned long BLOQUEIO_MESMA_TAG_MS = 1800;
const unsigned long HEARTBEAT_INTERVAL_MS = 5000;

String ultimoUID = "";

unsigned long ultimaLeituraMs = 0;
unsigned long ultimoHeartbeatMs = 0;

byte rc522Version = 0;


// ================================
// BUZZER
// ================================

void buzzerDesligar() {
  noTone(BUZZER_PIN);
  digitalWrite(BUZZER_PIN, HIGH);
}

void beep(int frequencia, int duracao) {
  tone(BUZZER_PIN, frequencia);

  delay(duracao);

  buzzerDesligar();

  delay(20);
}

void somSucesso() {
  beep(1200, 100);
}

void somErro() {
  beep(300, 160);

  delay(70);

  beep(220, 180);
}

void somAdmin() {
  beep(700, 80);
  beep(950, 80);
  beep(1300, 130);
}

void somBoot() {
  beep(850, 70);

  delay(50);

  beep(1150, 90);
}


// ================================
// LED
// ================================

void piscarLed(
  int pin,
  int vezes,
  int duracaoMs
) {

  for (int i = 0; i < vezes; i++) {

    digitalWrite(pin, HIGH);

    delay(duracaoMs);

    digitalWrite(pin, LOW);

    if (i < vezes - 1) {
      delay(duracaoMs);
    }
  }
}


// ================================
// WIFI
// ================================

bool conectarWiFi(
  unsigned long timeoutMs = 12000
) {

  if (WiFi.status() == WL_CONNECTED) {
    return true;
  }

  Serial.println();
  Serial.print("Conectando ao Wi-Fi");

  WiFi.mode(WIFI_STA);

  WiFi.disconnect(true);

  delay(300);

  WiFi.begin(
    WIFI_SSID,
    WIFI_PASSWORD
  );

  unsigned long inicio = millis();

  while (
    WiFi.status() != WL_CONNECTED &&
    millis() - inicio < timeoutMs
  ) {

    delay(350);

    Serial.print(".");
  }

  if (WiFi.status() == WL_CONNECTED) {

    Serial.println();

    Serial.println("Wi-Fi conectado!");

    Serial.print("IP ESP32: ");

    Serial.println(
      WiFi.localIP()
    );

    return true;
  }

  Serial.println();

  Serial.println(
    "Falha ao conectar no Wi-Fi"
  );

  return false;
}


// ================================
// RFID
// ================================

String uidParaString(
  const MFRC522::Uid& uid
) {

  String uidStr = "";

  for (
    byte i = 0;
    i < uid.size;
    i++
  ) {

    if (uid.uidByte[i] < 0x10) {
      uidStr += "0";
    }

    uidStr += String(
      uid.uidByte[i],
      HEX
    );
  }

  uidStr.toUpperCase();

  return uidStr;
}


// ================================
// SINALIZAÇÃO
// ================================

void sinalizarResposta(
  int httpCode,
  const String& resposta
) {

  if (httpCode == 200) {

    if (
      resposta.indexOf(
        "\"mode\":\"admin\""
      ) >= 0
    ) {

      piscarLed(
        LED_VERDE,
        2,
        100
      );

      somAdmin();

    } else {

      piscarLed(
        LED_VERDE,
        1,
        180
      );

      somSucesso();
    }

  } else {

    piscarLed(
      LED_VERMELHO,
      2,
      150
    );

    somErro();
  }
}


// ================================
// AUTORIZAÇÃO
// ================================

void adicionarAutorizacao(
  HTTPClient& http
) {

  http.addHeader(
    "Authorization",
    "Bearer " + String(DEVICE_TOKEN)
  );
}


// ================================
// HTTP / HTTPS
// ================================

bool iniciarHttpSeguro(
  HTTPClient& http,
  WiFiClient& plainClient,
  WiFiClientSecure& secureClient,
  const String& url
) {

  if (url.startsWith("https://")) {

    if (!ROOT_CA_CONFIGURED) {

      Serial.println(
        "ERRO: configure ROOT_CA no config.h."
      );

      return false;
    }

    secureClient.setCACert(ROOT_CA);

    return http.begin(
      secureClient,
      url
    );
  }

  if (!ALLOW_HTTP_LOCAL) {

    Serial.println(
      "ERRO: HTTP sem TLS bloqueado."
    );

    return false;
  }

  return http.begin(
    plainClient,
    url
  );
}


// ================================
// URL BASE
// ================================

String baseServidor() {

  String base = SERVER_URL;

  int pos =
    base.indexOf(
      "/api/scan"
    );

  if (pos >= 0) {

    base =
      base.substring(
        0,
        pos
      );
  }

  return base;
}


// ================================
// HEARTBEAT
// ================================

void enviarHeartbeat() {

  if (
    WiFi.status() != WL_CONNECTED
  ) {

    return;
  }

  WiFiClient plainClient;
  WiFiClientSecure secureClient;
  HTTPClient http;

  String url =
    baseServidor()
    +
    "/api/device/heartbeat";

  if (
    !iniciarHttpSeguro(
      http,
      plainClient,
      secureClient,
      url
    )
  ) {

    return;
  }

  http.addHeader(
    "Content-Type",
    "application/json"
  );

  adicionarAutorizacao(
    http
  );

  http.setConnectTimeout(
    3000
  );

  http.setTimeout(
    5000
  );

  String rc522Hex =
    String(
      rc522Version,
      HEX
    );

  rc522Hex.toUpperCase();

  String payload =
    "{\"terminal_id\":\""
    + String(TERMINAL_ID)

    + "\",\"firmware_version\":\""
    + String(FIRMWARE_VERSION)

    + "\",\"ip_address\":\""
    + WiFi.localIP().toString()

    + "\",\"wifi_rssi\":"
    + String(WiFi.RSSI())

    + ",\"rc522_version\":\"0x"
    + rc522Hex

    + "\",\"reader_ok\":"
    + String(
        rc522Version == 0x00 ||
        rc522Version == 0xFF
        ? "false"
        : "true"
      )

    + ",\"uptime_ms\":"
    + String(millis())

    + "}";

  int code =
    http.POST(payload);

  Serial.print(
    "Heartbeat HTTP: "
  );

  Serial.println(
    code
  );

  if (code > 0) {

    String resposta =
      http.getString();

    if (resposta.length()) {

      Serial.print(
        "Heartbeat resposta: "
      );

      Serial.println(
        resposta
      );
    }
  }

  http.end();
}


// ================================
// ENVIAR UID
// ================================

void enviarUID(
  const String& uid
) {

  if (!conectarWiFi()) {

    sinalizarResposta(
      -1,
      ""
    );

    return;
  }

  WiFiClient plainClient;
  WiFiClientSecure secureClient;
  HTTPClient http;

  if (
    !iniciarHttpSeguro(
      http,
      plainClient,
      secureClient,
      String(SERVER_URL)
    )
  ) {

    sinalizarResposta(
      -1,
      ""
    );

    return;
  }

  http.addHeader(
    "Content-Type",
    "application/json"
  );

  adicionarAutorizacao(
    http
  );

  http.setConnectTimeout(
    3000
  );

  http.setTimeout(
    5000
  );

  String payload =
    "{\"uid\":\""
    + uid
    + "\"}";

  int httpCode =
    http.POST(payload);

  String resposta =
    httpCode > 0
    ? http.getString()
    : "";

  Serial.println();
  Serial.println(
    "----------------------"
  );

  Serial.print(
    "UID: "
  );

  Serial.println(
    uid
  );

  Serial.print(
    "HTTP: "
  );

  Serial.println(
    httpCode
  );

  if (resposta.length()) {

    Serial.print(
      "Backend: "
    );

    Serial.println(
      resposta
    );
  }

  sinalizarResposta(
    httpCode,
    resposta
  );

  http.end();
}


// ================================
// SETUP
// ================================

void setup() {

  Serial.begin(115200);

  delay(800);

  pinMode(
    LED_VERDE,
    OUTPUT
  );

  pinMode(
    LED_VERMELHO,
    OUTPUT
  );

  pinMode(
    BUZZER_PIN,
    OUTPUT
  );

  digitalWrite(
    LED_VERDE,
    LOW
  );

  digitalWrite(
    LED_VERMELHO,
    LOW
  );

  digitalWrite(
    BUZZER_PIN,
    HIGH
  );

  SPI.begin(
    18,
    19,
    23,
    5
  );

  mfrc522.PCD_Init();

  delay(100);

  Serial.println();
  Serial.println(
    "SMART CHECKOUT RFID V8"
  );

  rc522Version =
    mfrc522.PCD_ReadRegister(
      MFRC522::VersionReg
    );

  Serial.print(
    "MFRC522 VersionReg: 0x"
  );

  Serial.println(
    rc522Version,
    HEX
  );

  conectarWiFi();

  enviarHeartbeat();

  ultimoHeartbeatMs =
    millis();

  somBoot();

  buzzerDesligar();

  Serial.println(
    "Terminal pronto."
  );

  Serial.println(
    "Aproxime uma tag RFID."
  );
}


// ================================
// LOOP
// ================================

void loop() {

  if (
    WiFi.status() != WL_CONNECTED
  ) {

    conectarWiFi(
      4000
    );
  }

  if (
    millis()
    -
    ultimoHeartbeatMs
    >=
    HEARTBEAT_INTERVAL_MS
  ) {

    enviarHeartbeat();

    ultimoHeartbeatMs =
      millis();
  }

  if (
    !mfrc522.PICC_IsNewCardPresent()
    ||
    !mfrc522.PICC_ReadCardSerial()
  ) {

    delay(35);

    return;
  }

  String uid =
    uidParaString(
      mfrc522.uid
    );

  unsigned long agora =
    millis();

  bool repetida =
    (
      uid == ultimoUID
      &&
      agora - ultimaLeituraMs
      <
      BLOQUEIO_MESMA_TAG_MS
    );

  if (!repetida) {

    ultimoUID = uid;

    ultimaLeituraMs =
      agora;

    enviarUID(
      uid
    );

  } else {

    Serial.print(
      "Leitura repetida ignorada: "
    );

    Serial.println(
      uid
    );
  }

  mfrc522.PICC_HaltA();

  mfrc522.PCD_StopCrypto1();

  buzzerDesligar();

  delay(120);
}