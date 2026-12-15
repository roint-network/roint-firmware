// ROInt network node firmware.
//
// One firmware for every supported board and MQ sensor combination:
//   - generates a P-256 device key on first boot; the private key never leaves the chip
//   - answers identity and challenge-signing requests over USB (hardware verification)
//   - streams raw readings over USB for the browser hardware test
//   - joins Wi-Fi and uploads signed readings to the ROInt server
//   - keeps signing readings while offline and stores them in flash, then uploads the
//     backlog in order when the network returns (offline buffer, needs NTP time)
//   - runs guided sample sessions (0.4): a session arrives in the reply to a regular upload;
//     the node pauses environment uploads, records once per second, and sends the whole
//     recording signed with its key and the session code
//   - opens a setup hotspot with a captive page to change Wi-Fi from a phone: hold BOOT
//     for 3 s, or automatically after 5 minutes without Wi-Fi
//
// USB protocol: one JSON object per line at 115200 baud, in both directions.

#include <Arduino.h>
#include <ArduinoJson.h>
#include <DNSServer.h>
#include <HTTPClient.h>
#include <LittleFS.h>
#include <Preferences.h>
#include <WebServer.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <esp_random.h>
#include <esp_system.h>
#include <memory>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/entropy.h>
#include <mbedtls/sha256.h>

#include <cstring>
#include <sys/time.h>

#ifndef ROINT_FIRMWARE_VERSION
#define ROINT_FIRMWARE_VERSION "0.4.0-node"
#endif

// ECDSA signing and HTTP in the same call need more than Arduino's default 8 KB loop stack.
SET_LOOP_TASK_STACK_SIZE(16 * 1024);

namespace {
constexpr uint32_t kSerialBaud = 115200;
constexpr uint32_t kUsbSampleIntervalMs = 2000;
constexpr uint32_t kDefaultUploadIntervalMs = 10000;
constexpr uint32_t kWifiRetryMs = 15000;
constexpr size_t kCommandBufferSize = 768;
constexpr size_t kMaxChannels = 2;
constexpr const char* kPrefsNamespace = "roint-node";
constexpr const char* kChallengePrefix = "roint-node-challenge:";

// Offline buffer: while uploads can't get through, one signed reading every 30 s goes to
// flash, in two rotating files of up to 300 KB (~12 h). Oldest data is dropped when full.
constexpr uint32_t kBufferIntervalMs = 30000;
constexpr size_t kQueueFileLimit = 300 * 1024;
constexpr uint32_t kFlushGapMs = 300;
constexpr uint32_t kFlushRetryMs = 10000;
constexpr const char* kQueueOld = "/queue-old.txt";
constexpr const char* kQueueNew = "/queue-new.txt";

// Sample sessions.
constexpr size_t kSessionMaxPoints = 300;
constexpr uint8_t kSessionDeliverTries = 6;
constexpr uint32_t kSessionRetryMs = 10000;

// TLS: uploads to the official network (roint.network and its subdomains) are verified against
// Let's Encrypt's roots only, so a hostile Wi-Fi can't pose as the server: ISRG Root X1 (RSA)
// and X2 (ECDSA), and the Gen Y roots YE and YR (valid to 2045) that X2 cross-signs today.
// Certificate dates aren't checked (no time is needed), only the chain. Other HTTPS servers
// (self-hosted) are not verified; their uploads stay protected by the device signature.
const char kOfficialRootCAs[] PROGMEM = R"PEM(
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQsw
CQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2gg
R3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00
MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBT
ZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYw
EAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW
+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9
ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T
AQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZI
zj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdW
tL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1
/q4AaOeMSQ+2b1tbFfLn
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIB2TCCAWCgAwIBAgIRAKQCa6LvbHwg1AR+XmWmk4AwCgYIKoZIzj0EAwMwLjEL
MAkGA1UEBhMCVVMxDTALBgNVBAoTBElTUkcxEDAOBgNVBAMTB1Jvb3QgWUUwHhcN
MjUwOTAzMDAwMDAwWhcNNDUwOTAyMjM1OTU5WjAuMQswCQYDVQQGEwJVUzENMAsG
A1UEChMESVNSRzEQMA4GA1UEAxMHUm9vdCBZRTB2MBAGByqGSM49AgEGBSuBBAAi
A2IABDwS/6vhrcVqcbBo+wgdI3fwn9x7DNJJOY/lTOti0vkwuRN87RhEhTH17E7X
yFjWsPYhIPt/wzOqxTd2b+4ZJNy9ID04YywF9U5zasDVyGSNErVNtz8uSGh5izW8
7j77GaNCMEAwDgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0O
BBYEFKPIJlqOoUzQNWP8myPIOq5W809WMAoGCCqGSM49BAMDA2cAMGQCMHhMr8N9
LdL1VQKs9BdV81r76eXRB6mtjuNjzk6/lBsPNToWLTDzGYgtQKO1jl63uAIwGV7m
onyF377c+MM1oqVNs17sgu7F9YKZwgLmVbeOMDbKAXHtKMDLbiGllCcs8f47
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFKTCCAxGgAwIBAgIRAOxGNJNgz0sP+KmC2Tqpyj0wDQYJKoZIhvcNAQELBQAw
LjELMAkGA1UEBhMCVVMxDTALBgNVBAoTBElTUkcxEDAOBgNVBAMTB1Jvb3QgWVIw
HhcNMjUwOTAzMDAwMDAwWhcNNDUwOTAyMjM1OTU5WjAuMQswCQYDVQQGEwJVUzEN
MAsGA1UEChMESVNSRzEQMA4GA1UEAxMHUm9vdCBZUjCCAiIwDQYJKoZIhvcNAQEB
BQADggIPADCCAgoCggIBANvGJnN78CTJdWL3+eGfsLN5TrNBJs+VH9hRXqRbwxu9
sGNiB0BD1fcOxbSUQCJIM1xE13Db+5Cw1w0s0EBYsvuIP/6joF0w8cuImbgR1OGg
YbSQ4OpzI+DG8SGuTlcE873OCS+kh3srlo6vl43M5OJg4Aeo1sfHp6kTJDoIiFBN
JAY+OKfX/FUvYKuhjT+no49lmqmupSBI5PkBQiqrEGtWU5uxU/cQWHGu8jSjFBzn
ZqvbNPLMXMLFxCb3WTfrJBXXjqvWG+v4bjzxjjeAtOlU7qarRDvNOyAuQYLln904
M+faKx8hnLCpJ15ZqaEgcNlY+9MMWcC5yvL2A2j3l9+2buggZX+dOE91zYmIdawT
vSZuVvlbRrAlLxIB6pwMBjneXCjYQ8+3BCCjssbSNpZU3hTcBDdhfAlEDlYr6pEa
tnMdmDT5BqnKC92bd0EhM1fbLHioLccLCuievT8ZkPhZrq7Mii7gNXAcUEAR8+lz
Yal+9zTg7C5DALyVOeG/CqfRAMn1KSHCR0NSA6P8tn/mGRlnCct5rtVCLnVySVpU
6H1qGg3DgTOuskf8eahTMiYbI5ezPJmO5ertalskQ1utp74+eDy92PI4ftHKTbq9
IWhH4YZKh3WnJEIt+oQvlYZbY8tpEroKrFB6PFGzrJIDRyts4HqvuH52RFj2zv/B
AgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1Ud
DgQWBBTe51tg0CJtQCh9Pw0B/qS1UrRRlDANBgkqhkiG9w0BAQsFAAOCAgEAWHnf
713Bdkq7t5yN2dNIgQakUb94X9WuyhMEHHkgx4oDpSUlnG0w4g94MoqaEUE31ZjR
LU7L5LD1g9ujFHTQu8AD215AHMVQFbm6j8hQxdXHAzDajFNQnOlDJrLjzIx176oy
AjvUtejZx2NNmdb5fd0WGVGsCdoAJ3N8ozo7ajE8t6vfxStZb4BQ9WYJGHUDrv2N
i5tJF6CNiPnlzs3BUfECRbE4JSk+jvy8+VoGiFE8qsH/j78x2fjgQhAQFV7P7Zxy
dBTZ1wEkNpZNW2qnaK1SKBLa+xf6E06YRIq5uaI+HWH8SY1y5VbRgzq40EKg3yxP
06fz+uYAUIFJoLNfhwRCc3Q6pQVuMX3yAjHAes4gk4moGcLQ5p7HAh39yeylZc1J
41sx/jKwLIkPE6Rr1Nf4pxdsxf9SA4yOEiAkDgq04DVxn8hgYFdUtBCuiuVC2heA
EiqVEa+8QZjuw8Gj0EbHXcRd1nInvGqRS1o9Is7YBdQN57X1AYveGBNNqjICSb7c
awuw1EawTDrs13VUlJVEsbQ0/O/1aaV73mCdOQ8azqL2KTv1Ewu1xbquE2S+kdQU
To9TUwat3wUA6cwXh1EfpS/3fJ0aGah5hdpRyoCLDlsSn8tkrjMfFFX0viC+GxHc
sI1ANRYvqSFC2X1VRZfDg+wD6E21BccmifG4yWc=
-----END CERTIFICATE-----
)PEM";

bool isOfficialHost(const String& url) {
  if (!url.startsWith("https://")) return false;
  int end = url.indexOf('/', 8);
  String host = url.substring(8, end < 0 ? url.length() : end);
  const int colon = host.indexOf(':');
  if (colon >= 0) host = host.substring(0, colon);
  host.toLowerCase();
  return host == "roint.network" || host.endsWith(".roint.network");
}

// Setup hotspot.
constexpr uint8_t kBootButtonPin = 0;
constexpr uint32_t kBootHoldMs = 3000;
constexpr uint32_t kHotspotWindowMs = 10 * 60 * 1000;

struct SensorChannel {
  char sensor[8];
  uint8_t pin;
};

SensorChannel channels[kMaxChannels];
size_t channelCount = 0;

mbedtls_ecdsa_context deviceKey;
mbedtls_entropy_context entropy;
mbedtls_ctr_drbg_context drbg;
uint8_t publicKey[65];
char publicKeyHex[131];
char nodeId[17];
char bootId[17];
const char* resetReason = "unknown";

// Why the chip last restarted; uploaded so the network can spot power or crash loops remotely.
const char* describeResetReason(esp_reset_reason_t reason) {
  switch (reason) {
    case ESP_RST_POWERON: return "power_on";
    case ESP_RST_EXT: return "external";
    case ESP_RST_SW: return "software";
    case ESP_RST_PANIC: return "panic";
    case ESP_RST_INT_WDT: return "int_wdt";
    case ESP_RST_TASK_WDT: return "task_wdt";
    case ESP_RST_WDT: return "wdt";
    case ESP_RST_DEEPSLEEP: return "deep_sleep";
    case ESP_RST_BROWNOUT: return "brownout";
    case ESP_RST_SDIO: return "sdio";
    default: return "unknown";
  }
}

String wifiSsid;
String wifiPassword;
String serverUrl;
uint32_t uploadIntervalMs = kDefaultUploadIntervalMs;

uint32_t sequence = 0;
uint32_t lastUsbSampleAt = 0;
uint32_t lastUploadAt = 0;
uint32_t lastWifiAttemptAt = 0;
bool wifiAnnounced = false;
int lastUploadCode = 0;

bool fsReady = false;
uint32_t queueOffset = 0;  // bytes of kQueueOld already uploaded (persisted every few records)
uint32_t lastFlushAt = 0;
uint32_t flushBlockedUntil = 0;
uint8_t offsetDirty = 0;
bool ntpStarted = false;

WebServer portal(80);
DNSServer portalDns;
bool portalOn = false;
uint32_t portalUntil = 0;
uint32_t buttonDownAt = 0;
bool pendingWifiRestart = false;
String portalNetworks;

struct SampleSession {
  bool active = false;
  bool recorded = false;
  String id;
  String code;
  uint32_t intervalMs = 1000;
  uint32_t totalPoints = 0;
  uint32_t count = 0;
  uint32_t nextSampleAt = 0;
  uint32_t uptimeStart = 0;
  uint32_t uptimeEnd = 0;
  uint8_t deliverTries = 0;
  uint32_t nextDeliverAt = 0;
  uint16_t raw[kMaxChannels][kSessionMaxPoints];
  uint16_t mv[kMaxChannels][kSessionMaxPoints];
};
SampleSession session;

size_t queuedBytes();
char commandBuffer[kCommandBufferSize];
size_t commandLength = 0;

void toHex(const uint8_t* data, size_t length, char* out) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < length; ++i) {
    out[i * 2] = digits[data[i] >> 4];
    out[i * 2 + 1] = digits[data[i] & 0x0f];
  }
  out[length * 2] = '\0';
}

void emit(JsonDocument& message) {
  serializeJson(message, Serial);
  Serial.println();
}

void emitStatus(const char* status, const char* detail = nullptr) {
  JsonDocument message;
  message["type"] = "status";
  message["status"] = status;
  message["firmware"] = ROINT_FIRMWARE_VERSION;
  message["node_id"] = nodeId;
  if (detail != nullptr) message["detail"] = detail;
  emit(message);
}

bool isSupportedAdcPin(uint8_t pin) {
#if CONFIG_IDF_TARGET_ESP32S3
  return pin >= 1 && pin <= 10;
#else
  return pin == 32 || pin == 33 || pin == 34 || pin == 35 || pin == 36 || pin == 39;
#endif
}

bool isSupportedSensor(const char* sensor) {
  return strcmp(sensor, "MQ-3") == 0 || strcmp(sensor, "MQ-135") == 0;
}

// --- Device identity -------------------------------------------------------

bool loadOrCreateKey() {
  mbedtls_ecdsa_init(&deviceKey);
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&drbg);
  uint8_t personalization[16];
  esp_fill_random(personalization, sizeof(personalization));
  if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, personalization,
                            sizeof(personalization)) != 0) {
    return false;
  }

  Preferences prefs;
  prefs.begin(kPrefsNamespace, false);
  uint8_t privateKey[32];
  const size_t stored = prefs.getBytes("key", privateKey, sizeof(privateKey));
  bool ok;
  if (stored == sizeof(privateKey)) {
    ok = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &deviceKey, privateKey, sizeof(privateKey)) == 0 &&
         mbedtls_ecp_keypair_calc_public(&deviceKey, mbedtls_ctr_drbg_random, &drbg) == 0;
  } else {
    size_t written = 0;
    ok = mbedtls_ecdsa_genkey(&deviceKey, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, &drbg) == 0 &&
         mbedtls_ecp_write_key_ext(&deviceKey, &written, privateKey, sizeof(privateKey)) == 0 &&
         written == sizeof(privateKey) &&
         prefs.putBytes("key", privateKey, sizeof(privateKey)) == sizeof(privateKey);
  }
  prefs.end();
  memset(privateKey, 0, sizeof(privateKey));
  if (!ok) return false;

  size_t publicLength = 0;
  if (mbedtls_ecp_write_public_key(&deviceKey, MBEDTLS_ECP_PF_UNCOMPRESSED, &publicLength, publicKey,
                                   sizeof(publicKey)) != 0 ||
      publicLength != sizeof(publicKey)) {
    return false;
  }
  toHex(publicKey, sizeof(publicKey), publicKeyHex);

  // Node ID: first 8 bytes of SHA-256(public key), so the server can recompute it.
  uint8_t digest[32];
  mbedtls_sha256(publicKey, sizeof(publicKey), digest, 0);
  toHex(digest, 8, nodeId);
  return true;
}

// Signs SHA-256(data) and writes the DER signature as hex. Returns false on failure.
bool signHex(const uint8_t* data, size_t length, char* outHex, size_t outHexSize) {
  uint8_t digest[32];
  mbedtls_sha256(data, length, digest, 0);
  uint8_t signature[MBEDTLS_ECDSA_MAX_LEN];
  size_t signatureLength = 0;
  if (mbedtls_ecdsa_write_signature(&deviceKey, MBEDTLS_MD_SHA256, digest, sizeof(digest), signature,
                                    sizeof(signature), &signatureLength, mbedtls_ctr_drbg_random,
                                    &drbg) != 0 ||
      signatureLength * 2 + 1 > outHexSize) {
    return false;
  }
  toHex(signature, signatureLength, outHex);
  return true;
}

// --- Configuration ---------------------------------------------------------

void applyChannels() {
  for (size_t i = 0; i < channelCount; ++i) {
    pinMode(channels[i].pin, INPUT);
    analogSetPinAttenuation(channels[i].pin, ADC_11db);
  }
}

void saveChannels() {
  Preferences prefs;
  prefs.begin(kPrefsNamespace, false);
  prefs.putBytes("channels", channels, channelCount * sizeof(SensorChannel));
  prefs.putUChar("channel_n", static_cast<uint8_t>(channelCount));
  prefs.end();
}

void loadConfig() {
  Preferences prefs;
  prefs.begin(kPrefsNamespace, true);
  wifiSsid = prefs.getString("ssid", "");
  wifiPassword = prefs.getString("password", "");
  serverUrl = prefs.getString("server", "");
  uploadIntervalMs = prefs.getUInt("interval", kDefaultUploadIntervalMs);
  const uint8_t count = prefs.getUChar("channel_n", 0);
  if (count > 0 && count <= kMaxChannels &&
      prefs.getBytes("channels", channels, count * sizeof(SensorChannel)) == count * sizeof(SensorChannel)) {
    channelCount = count;
  }
  prefs.end();
  applyChannels();
}

void startWifi() {
  if (wifiSsid.isEmpty()) return;
  WiFi.mode(portalOn ? WIFI_AP_STA : WIFI_STA);
  WiFi.begin(wifiSsid.c_str(), wifiPassword.c_str());
  lastWifiAttemptAt = millis();
  wifiAnnounced = false;
  emitStatus("wifi_connecting");
}

void configureSensors(JsonDocument& command) {
  JsonArrayConst requested = command["channels"].as<JsonArrayConst>();
  if (requested.isNull() || requested.size() == 0 || requested.size() > kMaxChannels) {
    emitStatus("sensor_config_error", "Configure one or two supported MQ sensor channels.");
    return;
  }
  SensorChannel candidate[kMaxChannels];
  size_t count = 0;
  for (JsonObjectConst item : requested) {
    const char* sensor = item["sensor"] | "";
    const int pin = item["pin"] | -1;
    if (!isSupportedSensor(sensor) || pin < 0 || pin > 255 || !isSupportedAdcPin(static_cast<uint8_t>(pin))) {
      emitStatus("sensor_config_error", "Sensor type or ADC1 pin is not supported on this board.");
      return;
    }
    for (size_t i = 0; i < count; ++i) {
      if (candidate[i].pin == pin) {
        emitStatus("sensor_config_error", "Each sensor must use a different ADC pin.");
        return;
      }
    }
    strlcpy(candidate[count].sensor, sensor, sizeof(candidate[count].sensor));
    candidate[count].pin = static_cast<uint8_t>(pin);
    ++count;
  }
  memcpy(channels, candidate, count * sizeof(SensorChannel));
  channelCount = count;
  applyChannels();
  // "persist": false lets the browser probe pins without overwriting the saved setup.
  if (command["persist"] | true) saveChannels();

  JsonDocument response;
  response["type"] = "status";
  response["status"] = "sensor_configured";
  response["firmware"] = ROINT_FIRMWARE_VERSION;
  response["node_id"] = nodeId;
  response["channel_count"] = channelCount;
  emit(response);
}

void configureNetwork(JsonDocument& command) {
  const char* ssid = command["ssid"] | "";
  const char* password = command["password"] | "";
  const char* server = command["server"] | "";
  const uint32_t intervalSeconds = command["interval_s"] | (kDefaultUploadIntervalMs / 1000);
  if (strlen(ssid) == 0 || strlen(ssid) > 32 || strlen(password) > 63) {
    emitStatus("network_config_error", "Wi-Fi name or password length is invalid.");
    return;
  }
  if (strncmp(server, "http://", 7) != 0 && strncmp(server, "https://", 8) != 0) {
    emitStatus("network_config_error", "Server URL must start with http:// or https://.");
    return;
  }
  if (intervalSeconds < 5 || intervalSeconds > 3600) {
    emitStatus("network_config_error", "Upload interval must be between 5 and 3600 seconds.");
    return;
  }
  wifiSsid = ssid;
  wifiPassword = password;
  serverUrl = server;
  while (serverUrl.endsWith("/")) serverUrl.remove(serverUrl.length() - 1);
  uploadIntervalMs = intervalSeconds * 1000;

  Preferences prefs;
  prefs.begin(kPrefsNamespace, false);
  prefs.putString("ssid", wifiSsid);
  prefs.putString("password", wifiPassword);
  prefs.putString("server", serverUrl);
  prefs.putUInt("interval", uploadIntervalMs);
  prefs.end();
  emitStatus("network_configured");
  WiFi.disconnect(false, false);
  startWifi();
}

void forgetNetwork() {
  Preferences prefs;
  prefs.begin(kPrefsNamespace, false);
  prefs.remove("ssid");
  prefs.remove("password");
  prefs.remove("server");
  prefs.end();
  wifiSsid = "";
  wifiPassword = "";
  serverUrl = "";
  WiFi.disconnect(true, true);
  emitStatus("network_forgotten");
}

void sendIdentity() {
  JsonDocument message;
  message["type"] = "identity";
  message["firmware"] = ROINT_FIRMWARE_VERSION;
  message["node_id"] = nodeId;
  message["public_key"] = publicKeyHex;
  message["chip"] = ESP.getChipModel();
  message["channel_count"] = channelCount;
  message["network_configured"] = !serverUrl.isEmpty();
  message["reset_reason"] = resetReason;
  message["uptime_ms"] = millis();
  message["time_synced"] = time(nullptr) > 1700000000;
  message["buffered_bytes"] = queuedBytes();
  message["hotspot"] = portalOn;
  message["session"] = session.active ? session.id : "";
  emit(message);
}

void signChallenge(JsonDocument& command) {
  const char* challenge = command["challenge"] | "";
  const size_t length = strlen(challenge);
  if (length < 32 || length > 128) {
    emitStatus("command_error", "Challenge must be 32-128 characters.");
    return;
  }
  // Domain-separated so a challenge can never be confused with an upload body.
  String message = String(kChallengePrefix) + challenge;
  char signature[MBEDTLS_ECDSA_MAX_LEN * 2 + 1];
  if (!signHex(reinterpret_cast<const uint8_t*>(message.c_str()), message.length(), signature,
               sizeof(signature))) {
    emitStatus("command_error", "Could not sign the challenge.");
    return;
  }
  JsonDocument response;
  response["type"] = "signature";
  response["node_id"] = nodeId;
  response["challenge"] = challenge;
  response["signature"] = signature;
  emit(response);
}

void handleCommand(const char* line) {
  JsonDocument command;
  if (deserializeJson(command, line) != DeserializationError::Ok) {
    emitStatus("command_error", "Invalid JSON command.");
    return;
  }
  const char* name = command["command"] | "";
  if (strcmp(name, "identity") == 0) return sendIdentity();
  if (strcmp(name, "sign") == 0) return signChallenge(command);
  if (strcmp(name, "configure_sensors") == 0) return configureSensors(command);
  if (strcmp(name, "configure_network") == 0) return configureNetwork(command);
  if (strcmp(name, "forget_network") == 0) return forgetNetwork();
  emitStatus("command_error", "Unknown command.");
}

void readSerialCommands() {
  while (Serial.available() > 0) {
    const char value = static_cast<char>(Serial.read());
    if (value == '\r') continue;
    if (value == '\n') {
      commandBuffer[commandLength] = '\0';
      if (commandLength > 0) handleCommand(commandBuffer);
      commandLength = 0;
      continue;
    }
    if (commandLength + 1 >= kCommandBufferSize) {
      commandLength = 0;
      emitStatus("command_error", "Command exceeded the maximum size.");
      continue;
    }
    commandBuffer[commandLength++] = value;
  }
}

// --- Sampling and upload ---------------------------------------------------

void emitUsbReadings() {
  for (size_t i = 0; i < channelCount; ++i) {
    JsonDocument reading;
    reading["type"] = "reading";
    reading["firmware"] = ROINT_FIRMWARE_VERSION;
    reading["sequence"] = ++sequence;
    reading["uptime_ms"] = millis();
    reading["sensor"] = channels[i].sensor;
    reading["gpio"] = channels[i].pin;
    reading["adc_raw"] = analogRead(channels[i].pin);
    reading["adc_pin_mv"] = analogReadMilliVolts(channels[i].pin);
    emit(reading);
  }
}

bool timeSynced() { return time(nullptr) > 1700000000; }

// Builds one signed upload: the body (with measured_at when the clock is set) and its signature.
bool buildSignedUpload(String& payload, char* signature, size_t signatureSize) {
  static uint32_t uploadSequence = 0;
  JsonDocument body;
  body["node_id"] = nodeId;
  body["boot_id"] = bootId;
  body["seq"] = ++uploadSequence;
  body["uptime_ms"] = millis();
  body["firmware"] = ROINT_FIRMWARE_VERSION;
  if (WiFi.status() == WL_CONNECTED) body["rssi"] = WiFi.RSSI();
  body["reset_reason"] = resetReason;
  if (timeSynced()) {
    struct timeval now;
    gettimeofday(&now, nullptr);
    body["measured_at"] = static_cast<uint64_t>(now.tv_sec) * 1000ULL + now.tv_usec / 1000;
  }
  JsonArray readings = body["readings"].to<JsonArray>();
  for (size_t i = 0; i < channelCount; ++i) {
    JsonObject reading = readings.add<JsonObject>();
    reading["sensor"] = channels[i].sensor;
    reading["gpio"] = channels[i].pin;
    reading["adc_raw"] = analogRead(channels[i].pin);
    reading["adc_pin_mv"] = analogReadMilliVolts(channels[i].pin);
  }
  serializeJson(body, payload);
  return signHex(reinterpret_cast<const uint8_t*>(payload.c_str()), payload.length(), signature, signatureSize);
}

// POSTs a signed body to `path`; returns the HTTP code (<= 0 when the server couldn't be
// reached). With `response`, the reply body is returned too.
int postSigned(const String& path, const String& payload, const char* signature, String* response = nullptr) {
  const String url = serverUrl + path;
  // Declared before `http` so it is destroyed after it: ~HTTPClient() calls stop() on its
  // client, and with a kept-alive connection that pointer would otherwise already be freed
  // (a use-after-free that crashed the node right after its first upload).
  std::unique_ptr<WiFiClient> client;
  if (url.startsWith("https://")) {
    // Upload bodies are signed by the device key either way; for the official network the
    // server's certificate chain must also lead to one of the pinned roots above.
    auto secure = std::make_unique<WiFiClientSecure>();
    if (isOfficialHost(url)) secure->setCACert(kOfficialRootCAs);
    else secure->setInsecure();
    client = std::move(secure);
  } else {
    client = std::make_unique<WiFiClient>();
  }
  HTTPClient http;
  // Each request uses a fresh client, so never keep the connection open for reuse.
  http.setReuse(false);
  if (!http.begin(*client, url)) return -100;
  http.setTimeout(8000);
  http.addHeader("Content-Type", "application/json");
  http.addHeader("X-ROInt-Signature", signature);
  const int code = http.POST(payload);
  if (response != nullptr && code > 0) *response = http.getString();
  http.end();
  return code;
}

int postUpload(const String& payload, const char* signature, String* response = nullptr) {
  return postSigned("/api/ingest", payload, signature, response);
}

// Worth keeping for later: the server was unreachable or busy, not rejecting the data.
bool retryable(int code) { return code <= 0 || code == 429 || code >= 500; }

void reportUpload(int code) {
  // Report the first result and every change, not every upload.
  if (code == lastUploadCode) return;
  JsonDocument status;
  status["type"] = "status";
  status["status"] = code == 200 ? "upload_ok" : "upload_error";
  status["firmware"] = ROINT_FIRMWARE_VERSION;
  status["node_id"] = nodeId;
  status["http_code"] = code;
  emit(status);
  lastUploadCode = code;
}

// --- Offline buffer --------------------------------------------------------

size_t fileSize(const char* path) {
  if (!fsReady || !LittleFS.exists(path)) return 0;
  File file = LittleFS.open(path, "r");
  const size_t size = file ? file.size() : 0;
  file.close();
  return size;
}

size_t queuedBytes() {
  const size_t old = fileSize(kQueueOld);
  return (old > queueOffset ? old - queueOffset : 0) + fileSize(kQueueNew);
}

void saveQueueOffset() {
  Preferences prefs;
  prefs.begin(kPrefsNamespace, false);
  prefs.putUInt("q_off", queueOffset);
  prefs.end();
  offsetDirty = 0;
}

// Moves the new file into the old (sending) slot. When both are full the oldest data is dropped.
void rotateQueue() {
  if (LittleFS.exists(kQueueOld)) {
    LittleFS.remove(kQueueOld);
    emitStatus("buffer_full", "Dropped the oldest offline readings to make room.");
  }
  LittleFS.rename(kQueueNew, kQueueOld);
  queueOffset = 0;
  saveQueueOffset();
}

void enqueue(const String& payload, const char* signature) {
  if (!fsReady) return;
  if (fileSize(kQueueNew) > kQueueFileLimit) rotateQueue();
  File file = LittleFS.open(kQueueNew, "a");
  if (!file) return;
  file.print(signature);
  file.print('\t');
  file.print(payload);
  file.print('\n');
  file.close();
}

// Sends the oldest stored upload; returns false when it should stop for now.
bool flushOne() {
  if (!LittleFS.exists(kQueueOld)) {
    if (!LittleFS.exists(kQueueNew)) return false;
    LittleFS.rename(kQueueNew, kQueueOld);
    queueOffset = 0;
  }
  File file = LittleFS.open(kQueueOld, "r");
  if (!file) return false;
  if (queueOffset >= file.size()) {
    file.close();
    LittleFS.remove(kQueueOld);
    queueOffset = 0;
    saveQueueOffset();
    if (!LittleFS.exists(kQueueNew)) emitStatus("backlog_sent");
    return true;
  }
  file.seek(queueOffset);
  const String line = file.readStringUntil('\n');
  const uint32_t next = file.position();
  file.close();
  const int tab = line.indexOf('\t');
  if (tab > 0) {
    const int code = postUpload(line.substring(tab + 1), line.substring(0, tab).c_str());
    reportUpload(code);
    if (retryable(code)) return false;  // keep it; try again later
    // 200, or a permanent rejection (e.g. already received): either way it's done.
  }
  queueOffset = next;
  if (++offsetDirty >= 10) saveQueueOffset();
  return true;
}

// --- Sample sessions --------------------------------------------------------

uint64_t epochMs() {
  if (!timeSynced()) return 0;
  struct timeval now;
  gettimeofday(&now, nullptr);
  return static_cast<uint64_t>(now.tv_sec) * 1000ULL + now.tv_usec / 1000;
}

// Signs and sends a small JSON body for the current session.
int postSessionBody(const char* what, JsonDocument& body) {
  String payload;
  serializeJson(body, payload);
  char signature[MBEDTLS_ECDSA_MAX_LEN * 2 + 1];
  if (!signHex(reinterpret_cast<const uint8_t*>(payload.c_str()), payload.length(), signature, sizeof(signature))) return -200;
  return postSigned("/api/sessions/" + session.id + "/" + what, payload, signature);
}

// The ingest reply may carry {"session":{id,code,baseline_s,exposure_s,recovery_s,interval_ms}}.
void maybeStartSession(const String& reply) {
  if (session.active || channelCount == 0 || reply.indexOf("\"session\"") < 0) return;
  JsonDocument doc;
  if (deserializeJson(doc, reply) != DeserializationError::Ok) return;
  JsonObjectConst command = doc["session"].as<JsonObjectConst>();
  if (command.isNull()) return;
  const uint32_t intervalMs = command["interval_ms"] | 1000;
  const uint32_t seconds = (command["baseline_s"] | 0) + (command["exposure_s"] | 0) + (command["recovery_s"] | 0);
  const uint32_t points = seconds * 1000 / (intervalMs ? intervalMs : 1000);
  if (points == 0 || points > kSessionMaxPoints || intervalMs < 200) {
    emitStatus("session_error", "The session protocol doesn't fit this firmware.");
    return;
  }
  session.id = String(command["id"] | "");
  session.code = String(command["code"] | "");
  if (session.id.isEmpty() || session.code.isEmpty()) return;
  session.intervalMs = intervalMs;
  session.totalPoints = points;
  session.count = 0;
  session.recorded = false;
  session.deliverTries = 0;
  session.uptimeStart = millis();
  session.nextSampleAt = session.uptimeStart;

  JsonDocument ack;
  ack["node_id"] = nodeId;
  ack["session_id"] = session.id;
  ack["code"] = session.code;
  ack["boot_id"] = bootId;
  ack["firmware"] = ROINT_FIRMWARE_VERSION;
  ack["uptime_ms"] = session.uptimeStart;
  const uint64_t now = epochMs();
  if (now) ack["started_at"] = now;
  for (int attempt = 0; attempt < 3; ++attempt) {
    const int code = postSessionBody("start", ack);
    if (code == 200) {
      session.active = true;
      JsonDocument status;
      status["type"] = "status";
      status["status"] = "session_started";
      status["node_id"] = nodeId;
      status["session_id"] = session.id;
      status["points"] = points;
      emit(status);
      return;
    }
    if (!retryable(code)) break;
    delay(500);
  }
  emitStatus("session_error", "The server didn't confirm the session start.");
}

void deliverSession() {
  JsonDocument body;
  body["node_id"] = nodeId;
  body["session_id"] = session.id;
  body["code"] = session.code;
  body["boot_id"] = bootId;
  body["firmware"] = ROINT_FIRMWARE_VERSION;
  body["interval_ms"] = session.intervalMs;
  body["uptime_start_ms"] = session.uptimeStart;
  body["uptime_end_ms"] = session.uptimeEnd;
  JsonArray out = body["channels"].to<JsonArray>();
  for (size_t c = 0; c < channelCount; ++c) {
    JsonObject channel = out.add<JsonObject>();
    channel["sensor"] = channels[c].sensor;
    channel["gpio"] = channels[c].pin;
    JsonArray raw = channel["raw"].to<JsonArray>();
    JsonArray mv = channel["mv"].to<JsonArray>();
    for (uint32_t i = 0; i < session.count; ++i) {
      raw.add(session.raw[c][i]);
      mv.add(session.mv[c][i]);
    }
  }
  const int code = postSessionBody("data", body);
  if (!retryable(code) || ++session.deliverTries >= kSessionDeliverTries) {
    JsonDocument status;
    status["type"] = "status";
    status["status"] = code == 200 ? "session_delivered" : "session_error";
    status["node_id"] = nodeId;
    status["session_id"] = session.id;
    status["http_code"] = code;
    emit(status);
    session.active = false;
    return;
  }
  session.nextDeliverAt = millis() + kSessionRetryMs;
}

// Records one point per interval, then delivers (retrying through short network drops).
void serviceSession() {
  if (!session.active) return;
  const uint32_t now = millis();
  if (!session.recorded) {
    if (static_cast<int32_t>(now - session.nextSampleAt) < 0) return;
    session.nextSampleAt += session.intervalMs;
    for (size_t c = 0; c < channelCount; ++c) {
      session.raw[c][session.count] = analogRead(channels[c].pin);
      session.mv[c][session.count] = analogReadMilliVolts(channels[c].pin);
    }
    if (++session.count >= session.totalPoints) {
      session.recorded = true;
      session.uptimeEnd = millis();
      session.nextDeliverAt = 0;
      emitStatus("session_recorded");
    }
    return;
  }
  if (WiFi.status() == WL_CONNECTED && static_cast<int32_t>(now - session.nextDeliverAt) >= 0) deliverSession();
}

// One reading per interval: straight to the server when online with no backlog, otherwise
// to the offline buffer (only when the clock is set, so readings keep their true time).
void takeReading() {
  String payload;
  char signature[MBEDTLS_ECDSA_MAX_LEN * 2 + 1];
  if (!buildSignedUpload(payload, signature, sizeof(signature))) {
    emitStatus("upload_error", "Could not sign the upload.");
    return;
  }
  const bool online = WiFi.status() == WL_CONNECTED && !serverUrl.isEmpty();
  if (online && queuedBytes() == 0) {
    String reply;
    const int code = postUpload(payload, signature, &reply);
    reportUpload(code);
    if (code == 200) maybeStartSession(reply);
    if (!retryable(code) || !timeSynced()) return;
  } else if (!timeSynced()) {
    return;
  }
  if (queuedBytes() == 0) emitStatus("buffering", "Storing signed readings until the server is reachable.");
  enqueue(payload, signature);
}

// --- Setup hotspot ----------------------------------------------------------

String htmlEscape(const String& value) {
  String out;
  for (const char c : value) {
    if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else if (c == '&') out += "&amp;";
    else if (c == '"') out += "&quot;";
    else out += c;
  }
  return out;
}

String portalPage(const String& notice) {
  String page = F("<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                  "<title>ROInt node setup</title><style>body{font:16px system-ui,sans-serif;margin:0;background:#07090d;color:#f2f5f9}"
                  "main{max-width:420px;margin:auto;padding:24px}h1{font-size:22px}small,p{color:#a8b2c1}label{display:block;margin:14px 0 6px}"
                  "input,select{width:100%;box-sizing:border-box;padding:12px;border-radius:10px;border:1px solid #2d3747;background:#0e121a;color:#f2f5f9;font-size:16px}"
                  "button{margin-top:18px;width:100%;padding:14px;border:0;border-radius:999px;background:#2ef2c1;color:#07090d;font-weight:700;font-size:16px}"
                  ".n{padding:12px;border-radius:10px;background:#0e2a26;color:#5cf4d2}</style></head><body><main>"
                  "<h1>ROInt node setup</h1>");
  page += "<p>Node <b>" + String(nodeId) + "</b> &middot; firmware " ROINT_FIRMWARE_VERSION "</p>";
  if (notice.length()) page += "<p class=n>" + notice + "</p>";
  page += F("<form method=post action=/save><label>Wi-Fi network (2.4 GHz)</label><select name=ssid>");
  page += portalNetworks;
  page += F("</select><label>Or type its name</label><input name=ssid_manual autocomplete=off placeholder='leave empty to use the list'>"
            "<label>Wi-Fi password</label><input name=password type=password autocomplete=off>");
  if (serverUrl.isEmpty()) {
    page += F("<label>ROInt server</label><input name=server placeholder='https://roint.network'>");
  } else {
    page += "<p><small>Uploads go to " + htmlEscape(serverUrl) + ". Your node key and identity stay on the chip.</small></p>";
  }
  page += F("<button>Save and connect</button></form><p><small>This hotspot closes by itself after 10 minutes.</small></p></main></body></html>");
  return page;
}

void stopPortal() {
  if (!portalOn) return;
  portal.stop();
  portalDns.stop();
  WiFi.softAPdisconnect(true);
  portalOn = false;
  WiFi.mode(WIFI_STA);
  emitStatus("hotspot_closed");
  if (!wifiSsid.isEmpty()) startWifi();
}

void startPortal(const char* reason) {
  if (portalOn) {
    portalUntil = millis() + kHotspotWindowMs;
    return;
  }
  WiFi.disconnect(false, false);
  WiFi.mode(WIFI_AP_STA);
  // List nearby networks once, before the hotspot starts using the radio.
  portalNetworks = "";
  const int found = WiFi.scanNetworks(false, false);
  for (int i = 0; i < found && i < 20; ++i) {
    const String name = htmlEscape(WiFi.SSID(i));
    if (name.length()) portalNetworks += "<option value=\"" + name + "\"" + (WiFi.SSID(i) == wifiSsid ? " selected" : "") + ">" + name + " (" + String(WiFi.RSSI(i)) + " dBm)</option>";
  }
  WiFi.scanDelete();
  const String apName = "ROInt-" + String(nodeId).substring(0, 6);
  WiFi.softAP(apName.c_str());
  portalDns.start(53, "*", WiFi.softAPIP());
  portalOn = true;
  portalUntil = millis() + kHotspotWindowMs;
  portal.begin();
  JsonDocument status;
  status["type"] = "status";
  status["status"] = "hotspot_open";
  status["node_id"] = nodeId;
  status["ssid"] = apName;
  status["reason"] = reason;
  emit(status);
}

void setupPortalRoutes() {
  portal.on("/", HTTP_GET, [] { portal.send(200, "text/html", portalPage("")); });
  portal.on("/save", HTTP_POST, [] {
    String ssid = portal.arg("ssid_manual");
    ssid.trim();
    if (ssid.isEmpty()) ssid = portal.arg("ssid");
    const String password = portal.arg("password");
    String server = portal.arg("server");
    server.trim();
    if (ssid.isEmpty() || ssid.length() > 32 || password.length() > 63) {
      portal.send(400, "text/html", portalPage("Choose a network, and check the password length."));
      return;
    }
    if (serverUrl.isEmpty() && !server.startsWith("http://") && !server.startsWith("https://")) {
      portal.send(400, "text/html", portalPage("Enter the ROInt server address, starting with https://."));
      return;
    }
    wifiSsid = ssid;
    wifiPassword = password;
    if (serverUrl.isEmpty()) {
      serverUrl = server;
      while (serverUrl.endsWith("/")) serverUrl.remove(serverUrl.length() - 1);
    }
    Preferences prefs;
    prefs.begin(kPrefsNamespace, false);
    prefs.putString("ssid", wifiSsid);
    prefs.putString("password", wifiPassword);
    prefs.putString("server", serverUrl);
    prefs.end();
    portal.send(200, "text/html", portalPage("Saved. The node is joining &ldquo;" + htmlEscape(ssid) + "&rdquo;; this hotspot will close. You can leave this page."));
    emitStatus("network_configured", "from setup hotspot");
    pendingWifiRestart = true;
  });
  // Phones probe these to detect a captive portal; send them to the setup page.
  portal.onNotFound([] {
    portal.sendHeader("Location", String("http://") + WiFi.softAPIP().toString() + "/", true);
    portal.send(302, "text/plain", "");
  });
}

void servicePortal() {
  // Hold BOOT for 3 s to open the hotspot on demand (needs physical access to the node).
  if (digitalRead(kBootButtonPin) == LOW) {
    if (buttonDownAt == 0) buttonDownAt = millis();
    else if (millis() - buttonDownAt >= kBootHoldMs) {
      buttonDownAt = 0;
      startPortal("button");
    }
  } else {
    buttonDownAt = 0;
  }
  if (!portalOn) return;
  portalDns.processNextRequest();
  portal.handleClient();
  if (pendingWifiRestart) {
    pendingWifiRestart = false;
    delay(500);  // let the confirmation page reach the phone
    stopPortal();
    return;
  }
  if (static_cast<int32_t>(millis() - portalUntil) > 0) stopPortal();
}

void serviceWifi() {
  if (wifiSsid.isEmpty() || portalOn) return;
  if (WiFi.status() == WL_CONNECTED) {
    if (!ntpStarted) {
      // Real time for measured_at, so offline readings keep the moment they were taken.
      configTime(0, 0, "pool.ntp.org", "time.google.com", "time.cloudflare.com");
      ntpStarted = true;
    }
    if (!wifiAnnounced) {
      wifiAnnounced = true;
      JsonDocument status;
      status["type"] = "status";
      status["status"] = "wifi_connected";
      status["firmware"] = ROINT_FIRMWARE_VERSION;
      status["node_id"] = nodeId;
      status["ip"] = WiFi.localIP().toString();
      emit(status);
    }
    return;
  }
  // The setup hotspot is open (no password), so it never opens by itself when Wi-Fi drops:
  // jamming the Wi-Fi must not let a stranger reconfigure the node. Hold BOOT for 3 s instead.
  if (millis() - lastWifiAttemptAt >= kWifiRetryMs) {
    emitStatus("wifi_retrying", "Could not reach the Wi-Fi network; retrying.");
    WiFi.disconnect(false, false);
    startWifi();
  }
}
}  // namespace

void setup() {
  Serial.begin(kSerialBaud);
  const uint32_t serialWaitStartedAt = millis();
  while (!Serial && millis() - serialWaitStartedAt < 3000) delay(10);
  analogReadResolution(12);

  resetReason = describeResetReason(esp_reset_reason());

  uint8_t bootBytes[8];
  esp_fill_random(bootBytes, sizeof(bootBytes));
  toHex(bootBytes, sizeof(bootBytes), bootId);

  if (!loadOrCreateKey()) {
    strlcpy(nodeId, "unavailable", sizeof(nodeId));
    emitStatus("key_error", "Could not create or load the device key.");
  }
  loadConfig();
  pinMode(kBootButtonPin, INPUT_PULLUP);
  fsReady = LittleFS.begin(true);
  if (fsReady) {
    Preferences prefs;
    prefs.begin(kPrefsNamespace, true);
    queueOffset = prefs.getUInt("q_off", 0);
    prefs.end();
  }
  setupPortalRoutes();
  emitStatus("ready", resetReason);
  if (wifiSsid.isEmpty()) startPortal("not_configured");
  else startWifi();
}

void loop() {
  readSerialCommands();
  serviceWifi();
  servicePortal();

  const uint32_t now = millis();
  if (channelCount > 0 && now - lastUsbSampleAt >= kUsbSampleIntervalMs) {
    lastUsbSampleAt = now;
    emitUsbReadings();
  }
  const bool online = WiFi.status() == WL_CONNECTED && !serverUrl.isEmpty();
  const uint32_t interval = online ? uploadIntervalMs : kBufferIntervalMs;
  serviceSession();
  // A session owns the sensors: environment uploads (and backlog flushing) pause meanwhile.
  if (!session.active && channelCount > 0 && !serverUrl.isEmpty() && now - lastUploadAt >= interval) {
    lastUploadAt = now;
    takeReading();
  }
  // Drain the offline backlog in order, quickly but without blocking the loop for long.
  if (!session.active && online && fsReady && now - lastFlushAt >= kFlushGapMs && static_cast<int32_t>(now - flushBlockedUntil) >= 0 && queuedBytes() > 0) {
    lastFlushAt = now;
    if (!flushOne()) flushBlockedUntil = now + kFlushRetryMs;
  }
  delay(5);
}
