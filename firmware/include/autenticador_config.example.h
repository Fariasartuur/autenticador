#pragma once
// Copie para autenticador_config.h ou gere com tools/configurar.py. Nao publique autenticador_config.h.
constexpr char WIFI_SSID[] = "PREENCHER";
constexpr char WIFI_PASSWORD[] = "PREENCHER";
constexpr char SERVER_HOST[] = "192.168.1.100";
constexpr uint16_t SERVER_PORT = 8000;
constexpr char SERVER_CA[] = "PREENCHER";
constexpr char ACCOUNT[] = "admin@lab.local";
constexpr char CARD_UID[] = "PREENCHER";  // hexadecimal maiusculo, sem espacos
constexpr char PIN_SALT[] = "PREENCHER";
constexpr char PIN_HASH[] = "PREENCHER"; // SHA256(salt + ':' + PIN)
constexpr char GESTURES[] = "LFR"; // L=esquerda, F=frente, R=direita, B=tras
// Ajustar a orientacao fisica com o diagnostico anterior. Neutro: Z positivo.
constexpr bool SWAP_XY = false;
constexpr int SIGN_X = 1, SIGN_Y = 1;
constexpr float ZERO_ROLL = 0.0f, ZERO_PITCH = 0.0f;
