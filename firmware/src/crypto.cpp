#include "crypto.h"
#include <Preferences.h>
#include <mbedtls/pk.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/sha256.h>
#include <mbedtls/base64.h>

static mbedtls_pk_context key;
static mbedtls_entropy_context entropy;
static mbedtls_ctr_drbg_context randomContext;

bool initIdentity() {
  mbedtls_pk_init(&key);
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&randomContext);
  const char *label = "autenticador-esp32";
  if (mbedtls_ctr_drbg_seed(&randomContext, mbedtls_entropy_func, &entropy,
      (const unsigned char*)label, strlen(label))) return false;
  Preferences nvs;
  if (!nvs.begin("identity", false)) return false;
  size_t len = nvs.getBytesLength("private");
  unsigned char buffer[512] = {};
  bool ok = false;
  if (len) {
    // Nunca sobrescrever uma identidade corrompida silenciosamente.
    ok = len <= sizeof(buffer) && nvs.getBytes("private", buffer, len) == len &&
         mbedtls_pk_parse_key(&key, buffer, len, nullptr, 0) == 0;
  } else if (!mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) &&
      !mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key),
                          mbedtls_ctr_drbg_random, &randomContext)) {
    int written = mbedtls_pk_write_key_der(&key, buffer, sizeof(buffer));
    ok = written > 0 && nvs.putBytes("private", buffer + sizeof(buffer) - written, written) == (size_t)written;
  }
  memset(buffer, 0, sizeof(buffer));
  nvs.end();
  if (!ok) return false;
  // Somente a chave PUBLICA sai pelo USB. Cadastre-a no servidor.
  if (mbedtls_pk_write_pubkey_pem(&key, buffer, sizeof(buffer))) return false;
  Serial.println((char*)buffer);
  return true;
}

String signMessage(const String &message) {
  unsigned char hash[32], signature[MBEDTLS_PK_SIGNATURE_MAX_SIZE], encoded[256];
  size_t size = 0, output = 0;
  if (mbedtls_sha256_ret((const unsigned char*)message.c_str(), message.length(), hash, 0) ||
      mbedtls_pk_sign(&key, MBEDTLS_MD_SHA256, hash, sizeof(hash), signature, &size,
                      mbedtls_ctr_drbg_random, &randomContext) ||
      mbedtls_base64_encode(encoded, sizeof(encoded)-1, &output, signature, size)) return "";
  encoded[output] = 0;
  return String((char*)encoded); // ECDSA DER + base64, igual ao servidor Python
}

String sha256Hex(const String &message) {
  unsigned char hash[32];
  if (mbedtls_sha256_ret((const unsigned char*)message.c_str(), message.length(), hash, 0)) return "";
  char result[65];
  for (int i=0; i<32; ++i) sprintf(result + i*2, "%02x", hash[i]);
  result[64] = 0;
  return String(result);
}

bool constantEqual(const String &a, const String &b) {
  if (a.length() != b.length()) return false;
  unsigned char difference = 0;
  for (size_t i=0; i<a.length(); ++i) difference |= a[i] ^ b[i];
  return difference == 0;
}
