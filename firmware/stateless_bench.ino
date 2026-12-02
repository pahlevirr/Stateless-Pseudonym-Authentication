#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <Preferences.h>
#include <algorithm>
#include <functional>
#include <esp_timer.h>
#include <esp_idf_version.h>
#include <mbedtls/version.h>
#include "bench_config.h"
#if __has_include("wifi_config.h")
#include "wifi_config.h"
#else
#include "wifi_config.example.h"
#endif
#include "device_identity.h"
#include "proto.h"

SET_LOOP_TASK_STACK_SIZE(16 * 1024);

static WiFiUDP udp;
static Preferences prefs;
static IPAddress serverIp;
static uint32_t cpuMhz;
static uint32_t samples[2048];

static float us(uint32_t cycles) { return (float)cycles / (float)cpuMhz; }
static uint32_t nowUs() { return (uint32_t)esp_timer_get_time(); }

static void bench(const char* name, int iters, std::function<void()> f) {
  for (int i = 0; i < 3; i++) f();
  for (int i = 0; i < iters; i++) { uint32_t a = cyc(); f(); samples[i] = cyc() - a; }
  double sum = 0, sum2 = 0;
  for (int i = 0; i < iters; i++) { double v = us(samples[i]); sum += v; sum2 += v * v; }
  double mean = sum / iters, sd = sqrt(max(0.0, sum2 / iters - mean * mean));
  std::sort(samples, samples + iters);
  Serial.printf("#MICRO,%s,%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\n", name, iters, mean, sd, us(samples[0]),
                us(samples[iters / 2]), us(samples[(int)(iters * 0.95)]), us(samples[iters - 1]));
}

static void microBenchmarks() {
  uint8_t key[32], m[192], out[32], pub[32], pub2[32], z[32], kw[32], sk[32];
  esp_fill_random(key, 32); esp_fill_random(m, sizeof(m));
  bench("hmac_sha256_33B", MICRO_ITERS_HMAC, [&] { H(out, key, 32, m, 33); });
  bench("hmac_sha256_97B_tag3", MICRO_ITERS_HMAC, [&] { H(out, key, 32, m, 97); });
  bench("hmac_sha256_129B_tag4", MICRO_ITERS_HMAC, [&] { H(out, key, 32, m, 129); });
  bench("hkdf_extract_expand_64B", MICRO_ITERS_HMAC, [&] { hkdf_wrap_sk(kw, sk, m, m + 16, m + 32); });
  bench("random_16B", MICRO_ITERS_HMAC, [&] { esp_fill_random(m, 16); });
  bench("random_32B", MICRO_ITERS_HMAC, [&] { esp_fill_random(m, 32); });
  g_x25519_impl = X25519_MBEDTLS;
  bench("x25519_keygen_public", MICRO_ITERS_X25519, [&] { x25519_gen(pub); });
  x25519_gen(pub2);
  bench("x25519_shared_secret", MICRO_ITERS_X25519, [&] { x25519_gen(pub); x25519_shared(z, pub2); });

  {
    uint8_t priv[32], pp[32], peer[32], z[32], pub[32], zc[32], pubc[32];
    esp_fill_random(priv, 32); priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
    esp_fill_random(pp, 32); pp[0] &= 248; pp[31] &= 127; pp[31] |= 64;
    x25519_priv_import(pp); x25519_base_mbedtls(peer);
    x25519_priv_import(priv);
    bench("x25519_mbedtls_basepoint_mul", MICRO_ITERS_X25519, [&] { x25519_base_mbedtls(pub); });
    bench("x25519_mbedtls_variable_point_mul", MICRO_ITERS_X25519, [&] { x25519_var_mbedtls(z, peer); });
    bench("x25519_crypto_basepoint_mul", MICRO_ITERS_X25519, [&] { x25519_base_crypto(pubc); });
    bench("x25519_crypto_variable_point_mul", MICRO_ITERS_X25519, [&] { x25519_var_crypto(zc, peer); });
  }
  prefs.begin("stl_bench", false);
  uint8_t t[32]; esp_fill_random(t, 32);
  bench("nvs_write_ticket_32B", MICRO_ITERS_NVS, [&] { t[0]++; prefs.putBytes("tk", t, 32); });
  prefs.end();
}

static bool wifiUp() {
  if (WiFi.status() == WL_CONNECTED) return true;
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) delay(100);
  if (WiFi.status() != WL_CONNECTED) return false;
#if WIFI_SLEEP_OFF
  WiFi.setSleep(false);
#endif
  serverIp.fromString(SERVER_IP);
  udp.begin(9001);
  Serial.printf("#INFO,wifi_ip,%s\n#INFO,wifi_rssi_dbm,%d\n", WiFi.localIP().toString().c_str(), WiFi.RSSI());
  return true;
}

static bool recvExact(uint8_t* buf, size_t want, uint32_t timeoutMs) {
  uint32_t t0 = millis();
  while (millis() - t0 < timeoutMs) {
    int n = udp.parsePacket();
    if (n > 0) {
      uint8_t tmp[256]; int r = udp.read(tmp, min(n, 256));
      if ((size_t)n == want && r == (int)want) { memcpy(buf, tmp, want); return true; }
    }
    delay(0);
  }
  return false;
}
static void sendPkt(const uint8_t* p, size_t n) { udp.beginPacket(serverIp, SERVER_PORT); udp.write(p, n); udp.endPacket(); }

static void loadTicket(bool reset = false) {
  prefs.begin("stl_bench", false);
  uint8_t prov[32] = {0};
  bool same = prefs.getBytesLength("prov") == 32 && prefs.getBytes("prov", prov, 32) == 32 && memcmp(prov, DEV_T0, 32) == 0;
  if (reset || !same || prefs.getBytesLength("ticket") != 32) {
    prefs.putBytes("prov", DEV_T0, 32);
    prefs.putBytes("ticket", DEV_T0, 32);
    memcpy(g_ticket, DEV_T0, 32);
    Serial.println("#INFO,ticket,reset to the initial ticket T0");
  } else {
    prefs.getBytes("ticket", g_ticket, 32);
  }
  prefs.end();
}

static void protocolRuns(int runs, int impl = X25519_MBEDTLS) {
  g_x25519_impl = impl;
  Serial.printf("#INFO,x25519_impl,%s\n", x25519_impl_name(impl));
  if (!wifiUp()) { Serial.println("#ERROR,wifi_connect_failed"); return; }
  memcpy(g_kd, DEV_KD, 32);
  loadTicket();
  uint8_t ns[16], msg3[96], m4[80], sk[32];
  for (int run = 0; run < runs; run++) {
    g_ops = Ops();
    Phases total, ph;
    uint32_t tStart = nowUs(), nvsUs = 0, txAll = 0, rxAll = 0;
    int attempts = 0; bool ok = false;
    while (attempts < MAX_ATTEMPTS && !ok) {
      attempts++;
      sendPkt(g_ticket, 32); txAll += 32;
      if (!recvExact(ns, 16, ATTEMPT_TIMEOUT_MS)) continue;
      rxAll += 16;
      ph = Phases();
      dev_new_session(msg3, ns, &ph);
      total.keygen += ph.keygen; total.tag3 += ph.tag3;
      sendPkt(msg3, 96); txAll += 96;
      if (!recvExact(m4, 80, ATTEMPT_TIMEOUT_MS)) continue;
      rxAll += 80;
      ok = dev_on_msg4(m4, sk, &ph);
      total.tag4 += ph.tag4; total.ecdh += ph.ecdh; total.hkdf += ph.hkdf;
    }
    if (ok && STORE_TICKET) {
      uint32_t a = nowUs();
      prefs.begin("stl_bench", false); prefs.putBytes("ticket", g_ticket, 32); prefs.end();
      nvsUs = nowUs() - a;
    }
    uint32_t tTotal = nowUs() - tStart;
    float compute = us(total.keygen + total.tag3 + total.ecdh + total.hkdf + total.tag4);

    Serial.printf("#RUN,%d,%d,%d,%u,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%u,%u,%u,%u,%u,%u\n", run, ok, attempts, tTotal, compute,
                  us(total.keygen), us(total.tag3), us(total.ecdh), us(total.hkdf), us(total.tag4), nvsUs,
                  g_ops.hmac, g_ops.x25519, g_ops.rand, txAll, rxAll);
    delay(RUN_GAP_MS);
  }
}

static void info() {
  Serial.printf("#INFO,chip,%s rev %d\n", ESP.getChipModel(), ESP.getChipRevision());
  Serial.printf("#INFO,cpu_mhz,%u\n#INFO,flash_mhz,%u\n", cpuMhz, ESP.getFlashChipSpeed() / 1000000);
  Serial.printf("#INFO,mbedtls,%s\n#INFO,idf,%s\n", MBEDTLS_VERSION_STRING, esp_get_idf_version());
  Serial.printf("#INFO,arduino_core,%d.%d.%d\n", ESP_ARDUINO_VERSION_MAJOR, ESP_ARDUINO_VERSION_MINOR, ESP_ARDUINO_VERSION_PATCH);
  Serial.printf("#INFO,sketch_bytes,%u\n#INFO,heap_free,%u\n#INFO,heap_min_free,%u\n", ESP.getSketchSize(), ESP.getFreeHeap(), ESP.getMinFreeHeap());

  Serial.printf("#INFO,stack_free_bytes,%u\n#INFO,stack_size_bytes,%u\n", uxTaskGetStackHighWaterMark(nullptr), getArduinoLoopTaskStackSize());
  Serial.printf("#INFO,config,runs=%d timeout_ms=%d store_ticket=%d wifi_sleep_off=%d\n", RUNS, ATTEMPT_TIMEOUT_MS, STORE_TICKET, WIFI_SLEEP_OFF);
}

static void runAll() {
  info();
  Serial.printf("#KAT,all,%s\n", proto_selftest() ? "ok" : "FAIL");
  microBenchmarks();
  protocolRuns(RUNS, X25519_MBEDTLS);
  protocolRuns(RUNS, X25519_CRYPTO);
  g_x25519_impl = X25519_MBEDTLS;
  info();
  Serial.println("#DONE");
}

void setup() {
  pinMode(4, OUTPUT); digitalWrite(4, HIGH);
  Serial.begin(115200);
  delay(1500);
  cpuMhz = getCpuFrequencyMhz();
  if (!proto_init()) { Serial.println("#ERROR,proto_init_failed"); return; }
  Serial.println("\n#INFO,sketch,stateless_bench");
  Serial.println("#INFO,commands,a=all k=selftest m=micro p=protocol(mbedtls) q=protocol(Crypto lib) i=info x=reset-ticket");
#if AUTO_RUN
  delay(3000);
  runAll();
#endif
}

void loop() {
  if (!Serial.available()) { delay(10); return; }
  switch (Serial.read()) {
    case 'a': runAll(); break;
    case 'k': Serial.printf("#KAT,all,%s\n", proto_selftest() ? "ok" : "FAIL"); break;
    case 'm': microBenchmarks(); break;
    case 'p': protocolRuns(RUNS, X25519_MBEDTLS); Serial.println("#DONE"); break;
    case 'q': protocolRuns(RUNS, X25519_CRYPTO); Serial.println("#DONE"); break;
    case 'i': info(); break;
    case 'x': loadTicket(true); break;
  }
}
