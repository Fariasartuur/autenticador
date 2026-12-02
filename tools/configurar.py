"""Cadastro local: gera autenticador_config.h sem colocar senha Wi-Fi ou PIN na linha de comando."""
import getpass
import hashlib
import json
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def main():
    cert = ROOT / "servidor/cert.pem"
    if not cert.exists():
        raise SystemExit("Execute primeiro servidor/gerar_certificado.py com o IP do notebook.")
    target = ROOT / "firmware/include/autenticador_config.h"
    if target.exists() and input("Substituir autenticador_config.h existente? Digite SIM: ") != "SIM":
        return
    ssid = input("Nome da rede Wi-Fi (2,4 GHz): ").strip()
    password = getpass.getpass("Senha Wi-Fi: ")
    host = input("IP/nome do notebook (mesmo do certificado, sem https://): ").strip()
    if not ssid or not host or any(c in host for c in '/: '):
        raise SystemExit("SSID/host invalido. Use IPv4 ou nome DNS.")
    uid = input("UID do cartao (obtido no seu teste): ").replace(" ", "").replace(":", "").upper()
    if len(uid) not in (8, 14, 20) or any(c not in "0123456789ABCDEF" for c in uid):
        raise SystemExit("UID deve ter 4, 7 ou 10 bytes hexadecimais.")
    pin = getpass.getpass("Novo PIN (4 a 12 digitos): ")
    if not pin.isascii() or not pin.isdigit() or not 4 <= len(pin) <= 12 or pin != getpass.getpass("Repita o PIN: "):
        raise SystemExit("PIN invalido ou confirmacao diferente.")
    gestures = getpass.getpass("Sequencia de 3 a 12 letras (L esquerda, F frente, R direita, B tras): ").upper()
    if not 3 <= len(gestures) <= 12 or any(c not in "LFRB" for c in gestures):
        raise SystemExit("Sequencia invalida.")
    salt = secrets.token_hex(16)
    values = dict(WIFI_SSID=ssid, WIFI_PASSWORD=password, SERVER_HOST=host,
                  SERVER_CA=cert.read_text(encoding="utf-8"), ACCOUNT="admin@lab.local",
                  CARD_UID=uid, PIN_SALT=salt,
                  PIN_HASH=hashlib.sha256(f"{salt}:{pin}".encode()).hexdigest(), GESTURES=gestures)
    lines = ["#pragma once", "// Arquivo local privado. Nao publicar."]
    # JSON ASCII produz literais C++ seguros inclusive para aspas e barras.
    for name, value in values.items():
        lines.append(f"constexpr char {name}[] = {json.dumps(value, ensure_ascii=True)};")
    lines += ["constexpr uint16_t SERVER_PORT = 8000;", "constexpr bool SWAP_XY = false;",
              "constexpr int SIGN_X = 1, SIGN_Y = 1;",
              "constexpr float ZERO_ROLL = 0.0f, ZERO_PITCH = 0.0f;"]
    target.write_text("\n".join(lines)+"\n", encoding="utf-8")
    print("autenticador_config.h criado. A chave privada ECDSA sera gerada dentro do ESP32.")

if __name__ == "__main__":
    main()
