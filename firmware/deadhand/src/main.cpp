// deadhand v0 (Cardputer ADV): dead man's switch. Each BtnA press signs a "pulse" (ed25519, signcheck format v1,
// kind "pulse") that the host verifies. Without pulses the host stops the watched process.
// Key: generated on the device at first boot, secret in NVS (plain, NO eFuse / flash encryption). Only `pubkey` is exposed.
// Pulse text: "ctr=<n> int=<seconds> grace=<seconds>"; ctr is a monotonic counter kept in NVS.
#include <M5Cardputer.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <Ed25519.h>
#include <SHA256.h>
#include <vector>
#include <NimBLEDevice.h>
#include "mbedtls/base64.h"
#include "esp_random.h"
#include "esp_mac.h"
#include "config.h"

#define SVC_UUID "5b1c0a40-6d1f-4c52-9a7e-3d0f8f4a21c1"
#define RX_UUID  "5b1c0a41-6d1f-4c52-9a7e-3d0f8f4a21c1"
#define TX_UUID  "5b1c0a42-6d1f-4c52-9a7e-3d0f8f4a21c1"

static const char* FWNAME = "deadhand v0";

static NimBLECharacteristic* txChar = nullptr;
static volatile bool bleConnected = false, bleSubscribed = false, bleNeedReady = false;
static bool lastBleShown = false;
static portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
static String bleRxBuf;
static std::vector<String> bleLines;

static uint8_t seed[32], pub[32];
static String pubB64, fpHex;
static uint32_t ctr = 0;

// host-provided state
static bool synced = false;             // got a hello with the time
static long long hostNow = 0;           // unix seconds at syncMs
static unsigned long syncMs = 0;
static uint32_t interval = 2400, grace = 300;
static String label = DH_DEFAULT_ID;
static bool armed = false;              // countdown running
static unsigned long lastPulseMs = 0;   // start of the current countdown
static bool viaSerial = false;

// UI
static unsigned long flashUntil = 0;
static const char* flashWord = nullptr;
static int prevRem = 0;
static int lastGraceBeep = 0;
static unsigned long lastDraw = 0, lastPress = 0;
static bool sound = DH_SOUND;

static String b64(const uint8_t* d, size_t n) {
  unsigned char out[128]; size_t ol = 0;
  mbedtls_base64_encode(out, sizeof(out), &ol, d, n);
  return String((const char*)out).substring(0, ol);
}
static String hexs(const uint8_t* d, size_t n) {
  String s; char t[3];
  for (size_t i = 0; i < n; i++) { snprintf(t, 3, "%02x", d[i]); s += t; }
  return s;
}

static void initKey() {
  Preferences p;
  p.begin("deadhand", false);
  if (p.getBytesLength("seed") == 32) p.getBytes("seed", seed, 32);
  else { esp_fill_random(seed, 32); p.putBytes("seed", seed, 32); }
  ctr = p.getUInt("ctr", 0);
  p.end();
  Ed25519::derivePublicKey(pub, seed);
  pubB64 = b64(pub, 32);
  SHA256 h; uint8_t dg[32];
  h.reset(); h.update(pub, 32); h.finalize(dg, 32);
  fpHex = hexs(dg, 8);
}

static long long unixNow() { return hostNow + (long long)((millis() - syncMs) / 1000); }
static int remaining() { return armed ? (int)interval - (int)((millis() - lastPulseMs) / 1000) : (int)interval; }

static void beep(int hz, int ms) { if (sound) M5Cardputer.Speaker.tone(hz, ms); }

// ---- display (Elektron style: mono + one orange accent, big blocky text, inverse plates) ----
static void bar(M5GFX& d, const char* l, const char* r, uint16_t fg, uint16_t bg) {
  d.fillRect(0, 0, 240, 20, fg); d.setTextSize(2); d.setTextColor(bg, fg);
  d.setCursor(4, 3); d.print(l);
  if (r) { d.setCursor(236 - 12 * strlen(r), 3); d.print(r); }
}

static void bigText(M5GFX& d, const char* s, int sz, uint16_t fg, uint16_t bg, int y0, int h) {
  d.setTextSize(sz); d.setTextColor(fg, bg);
  int w = strlen(s) * 6 * sz;
  d.setCursor((240 - w) / 2, y0 + (h - 8 * sz) / 2); d.print(s);
}

static void fmtLeft(int rem, char* out, size_t n) {
  if (rem >= 3600) snprintf(out, n, "%dH %02dM", rem / 3600, (rem % 3600) / 60);
  else if (rem >= 60) snprintf(out, n, "%d MIN", (rem + 59) / 60);
  else snprintf(out, n, "%d SEC", rem > 0 ? rem : 0);
}

static void draw() {
  auto& d = M5Cardputer.Display;
  const uint16_t BG = BLACK, FG = d.color565(238, 234, 226), OR = d.color565(255, 140, 0);
  const uint16_t DIM = d.color565(120, 120, 116), RD = d.color565(220, 40, 30);
  d.fillScreen(BG);
  d.setTextSize(1);
  unsigned long now = millis();
  const char* link = bleConnected ? "BLE LINK" : (viaSerial ? "USB LINK" : "NO LINK");
  bar(d, "DEADHAND", link, FG, BG);

  int rem = remaining();
  char big[16];
  uint16_t plate = FG, ink = BG, tileAcc = OR;
  const char* state = "LEFT";
  int bigSize = 6;
  if (flashWord && now < flashUntil) {
    snprintf(big, sizeof big, "%s", flashWord); bigSize = strlen(flashWord) <= 5 ? 7 : 5; state = strcmp(flashWord, "SENT") ? "NO HOST" : "SENT";
  } else if (!synced) {
    snprintf(big, sizeof big, "NO HOST"); bigSize = 5; state = "WAITING";
  } else if (!armed) {
    snprintf(big, sizeof big, "IDLE"); bigSize = 6; state = "PRESS";
  } else if (rem > 0) {
    fmtLeft(rem, big, sizeof big);
    if (rem <= DH_WARN_COLOR_S) { plate = OR; state = "SOON"; }
  } else if (rem > -(int)grace) {
    int g = rem + (int)grace;
    snprintf(big, sizeof big, "%d:%02d", g / 60, g % 60); plate = RD; ink = FG; state = "GRACE";
  } else {
    snprintf(big, sizeof big, "SILENT"); plate = RD; ink = FG; state = "DEAD";
  }
  d.fillRect(0, 23, 240, 68, plate);
  if (plate == FG) d.fillRect(6, 29, 14, 14, OR);   // block marker
  bigText(d, big, bigSize, ink, plate, 23, 68);

  // tiles
  d.setTextSize(2);
  d.fillRect(0, 95, 128, 20, tileAcc); d.setTextColor(BG, tileAcc); d.setCursor(6, 98); d.print("BTN=HERE");
  d.drawRect(132, 95, 108, 20, FG); d.setTextColor(FG, BG); d.setCursor(138, 98); d.print(state);

  d.setTextSize(1); d.setTextColor(DIM, BG);
  d.setCursor(4, 121); d.printf("PULSE #%u  FP %s", (unsigned)ctr, fpHex.substring(0, 8).c_str());
  if (armed && synced) {
    int span = interval + grace, pos = (int)interval - rem;   // bar fills toward the point of no return
    if (pos < 0) pos = 0;
    if (pos > span) pos = span;
    d.fillRect(0, 131, (int)(240L * (span - pos) / span), 4, rem > 0 ? OR : RD);
  }
}

static void bleSend(const String& line) {
  if (!txChar || !bleConnected) return;
  String s = line + "\n";
  for (size_t i = 0; i < s.length(); i += 20) {
    txChar->setValue((const uint8_t*)s.c_str() + i, min((size_t)20, s.length() - i));
    txChar->notify(); delay(15);
  }
}
static void reply(const String& out) {
  Serial.print(out); Serial.print("\n"); Serial.flush();
  bleSend(out);
}
static void err(const char* code) {
  JsonDocument doc; doc["error"] = code;
  String o; serializeJson(doc, o); reply(o);
}
static String readyMsg() {
  JsonDocument o; o["ready"] = FWNAME; o["fp"] = fpHex; o["ctr"] = ctr; o["armed"] = armed; o["synced"] = synced;
  String s; serializeJson(o, s); return s;
}

static bool okId(const String& s) {
  if (s.length() < 1 || s.length() > 64) return false;
  for (size_t i = 0; i < s.length(); i++) if (!(isalnum((unsigned char)s[i]) || strchr("._:@/-", s[i]))) return false;
  return true;
}

// Sign and send a pulse. Called ONLY from the physical button handler.
static void pulse() {
  ctr++;
  { Preferences p; p.begin("deadhand", false); p.putUInt("ctr", ctr); p.end(); }   // persist before signing: never reuse a counter
  uint8_t nb[8]; esp_fill_random(nb, 8);
  String nonce = hexs(nb, 8);
  long long iat = unixNow(), exp = iat + 600;
  char text[64]; snprintf(text, sizeof text, "ctr=%u int=%u grace=%u", (unsigned)ctr, (unsigned)interval, (unsigned)grace);
  // canonical bytes: "signcheck/v1\n" + v1,kind,id,choice,nonce,iat,exp,text joined by \n
  String body = String("signcheck/v1\nv1\npulse\n") + label + "\nalive\n" + nonce + "\n" +
                String((long long)iat) + "\n" + String((long long)exp) + "\n" + text;
  uint8_t sig[64];
  Ed25519::sign(sig, seed, pub, body.c_str(), body.length());
  JsonDocument doc;
  JsonObject m = doc["msg"].to<JsonObject>();
  m["v"] = "v1"; m["kind"] = "pulse"; m["id"] = label; m["choice"] = "alive"; m["nonce"] = nonce;
  m["iat"] = iat; m["exp"] = exp; m["text"] = text;
  doc["sig"] = b64(sig, 64); doc["fp"] = fpHex;
  String o; serializeJson(doc, o); reply(o);
  armed = true; lastPulseMs = millis(); prevRem = interval; lastGraceBeep = 0;
  flashWord = "SENT"; flashUntil = millis() + 1500;
  beep(1800, 60);
}

static void handleLine(const String& line) {
  JsonDocument doc;
  if (deserializeJson(doc, line)) { err("bad_json"); return; }
  String cmd = doc["cmd"] | "";
  if (cmd == "pubkey") {
    JsonDocument o; o["pubkey"] = pubB64; o["fp"] = fpHex; o["alg"] = "ed25519";
    String s; serializeJson(o, s); reply(s); return;
  }
  if (cmd == "hello") {
    if (!doc["now"].is<long long>() || doc["now"].as<long long>() < 1700000000LL) { err("bad_time"); return; }
    uint32_t iv = doc["interval"] | 0, gr = doc["grace"] | 0;
    if (iv < 30 || iv > 86400 || gr > 3600) { err("bad_interval"); return; }
    String id = doc["id"] | DH_DEFAULT_ID;
    if (!okId(id)) { err("bad_id"); return; }
    hostNow = doc["now"].as<long long>(); syncMs = millis(); synced = true;
    interval = iv; grace = gr; label = id;
    if (doc["arm"] | false) { armed = true; lastPulseMs = millis(); prevRem = interval; lastGraceBeep = 0; }
    reply(readyMsg()); draw(); return;
  }
  err("bad_cmd");
}

class SrvCb : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer*) override { bleConnected = true; }
  void onDisconnect(NimBLEServer*) override { bleConnected = false; bleSubscribed = false; NimBLEDevice::startAdvertising(); }
};
class RxCb : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* c) override {
    std::string v = c->getValue();
    portENTER_CRITICAL(&mux);
    for (char ch : v) {
      if (ch == '\n') { if (bleRxBuf.length()) bleLines.push_back(bleRxBuf); bleRxBuf = ""; }
      else if (bleRxBuf.length() < 1024) bleRxBuf += ch;
    }
    portEXIT_CRITICAL(&mux);
  }
};
class TxCb : public NimBLECharacteristicCallbacks {
  void onSubscribe(NimBLECharacteristic*, ble_gap_conn_desc*, uint16_t subValue) override {
    bleSubscribed = subValue & 1; if (bleSubscribed) bleNeedReady = true;
  }
};
static void bleInit() {
  // Own BT identity (random base MAC kept in NVS) so a stale bond to this board's factory address cannot interfere.
  {
    uint8_t mac[6]; Preferences p; p.begin("deadhand", false);
    if (p.getBytesLength("basemac") == 6) p.getBytes("basemac", mac, 6);
    else { esp_fill_random(mac, 6); mac[0] = (mac[0] & 0xFE) | 0x02; p.putBytes("basemac", mac, 6); }
    p.end();
    esp_base_mac_addr_set(mac);
  }
  NimBLEDevice::init(DH_BLE_NAME);
  NimBLEServer* srv = NimBLEDevice::createServer();
  srv->setCallbacks(new SrvCb());
  NimBLEService* svc = srv->createService(SVC_UUID);
  NimBLECharacteristic* rx = svc->createCharacteristic(RX_UUID, NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR);
  rx->setCallbacks(new RxCb());
  txChar = svc->createCharacteristic(TX_UUID, NIMBLE_PROPERTY::NOTIFY);
  txChar->setCallbacks(new TxCb());
  svc->start();
  NimBLEAdvertising* adv = NimBLEDevice::getAdvertising();
  adv->addServiceUUID(SVC_UUID); adv->setScanResponse(true); adv->start();
}

// warning sounds, once per crossing
static void tickSound() {
  if (!armed || !synced) return;
  int rem = remaining();
  for (int t : DH_WARN_AT_S) {
    if (prevRem > t && rem <= t) { if (t == 0) beep(900, 600); else beep(1400, 150); }
  }
  if (rem < 0 && rem > -(int)grace && DH_GRACE_BEEP_S > 0) {
    int k = (-rem) / DH_GRACE_BEEP_S;
    if (k != lastGraceBeep) { lastGraceBeep = k; beep(1100, 120); }
  }
  prevRem = rem;
}

void setup() {
  auto cfg = M5.config();
  M5Cardputer.begin(cfg, true);
  M5Cardputer.Display.setRotation(1);
  M5Cardputer.Display.setBrightness(DH_BRIGHTNESS);
  M5Cardputer.Speaker.setVolume(DH_VOLUME);
  Serial.begin(115200);
  delay(300);
  initKey();
  bleInit();
  Serial.println(readyMsg());
  draw();
}

void loop() {
  M5Cardputer.update();
  static String rx;
  while (Serial.available()) {
    char c = Serial.read();
    viaSerial = true;
    if (c == '\n') { if (rx.length()) handleLine(rx); rx = ""; }
    else if (rx.length() < 1024) rx += c;
  }
  if (bleNeedReady) { bleNeedReady = false; delay(100); bleSend(readyMsg()); }
  while (true) {
    String l;
    portENTER_CRITICAL(&mux);
    if (!bleLines.empty()) { l = bleLines.front(); bleLines.erase(bleLines.begin()); }
    portEXIT_CRITICAL(&mux);
    if (!l.length()) break;
    handleLine(l);
  }
  if (bleConnected != lastBleShown) { lastBleShown = bleConnected; draw(); }

  // The ONLY way to produce a signature: the physical side button (BtnA, GPIO0). The keyboard does nothing.
  if (M5Cardputer.BtnA.wasPressed() && millis() - lastPress > DH_PRESS_LOCKOUT_MS) {
    lastPress = millis();
    if (!synced) { flashWord = "NO HOST"; flashUntil = millis() + 1500; beep(400, 200); }
    else pulse();
    draw();
  }

  if (millis() - lastDraw > 1000) { lastDraw = millis(); tickSound(); draw(); }
}
