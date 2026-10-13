// signer v0 (Cardputer ADV): ed25519 sign-on-keypress, USB-serial + BLE.
// TEST KEY: generated on device at first boot, secret in NVS (plain, NO eFuse / flash encryption).
// Format: signcheck/FORMAT.md. Secret never leaves the device; only `pubkey` is exposed.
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

#define SVC_UUID "ae085458-92a4-4fc5-aef4-23ea3d7a6ed8"
#define RX_UUID  "d6e38f42-df40-4145-bb8c-ab651dfbda95"
#define TX_UUID  "8e04efe5-0694-4d35-8982-6bc31a4d9e78"

static const char* FWNAME = "signer v0 test";
static const unsigned long KEY_TIMEOUT_MS = 60000;
static const int MAX_TEXT = 156;
static const int COLS = 13, TEXT_ROWS = 3;   // request text drawn at size 3 (18 px/char)

static NimBLECharacteristic* txChar = nullptr;
static volatile bool bleConnected = false, bleSubscribed = false, bleNeedReady = false;
static bool lastBleShown = false;
static portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
static String bleRxBuf;
static std::vector<String> bleLines;

static uint8_t seed[32], pub[32];
static String pubB64, fpHex;

// pending request
static bool haveReq = false, sawEnd = false, replyBle = false;
static String rKind, rId, rNonce, rText;
static long long rIat = 0, rExp = 0;
static std::vector<String> lines;
static int topLine = 0;
static unsigned long reqStart = 0;
static String lastNote;
static bool armed = false;            // key edge detector: true only after >=1.5 s and all keys released
static unsigned long armAt = 0;
static unsigned long lastBeat = 0;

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
  p.begin("signer", false);
  if (p.getBytesLength("seed") == 32) p.getBytes("seed", seed, 32);
  else {
    esp_fill_random(seed, 32);
    p.putBytes("seed", seed, 32);
    p.putString("note", "TEST KEY, no eFuse");
  }
  p.end();
  Ed25519::derivePublicKey(pub, seed);
  pubB64 = b64(pub, 32);
  SHA256 h; uint8_t dg[32];
  h.reset(); h.update(pub, 32); h.finalize(dg, 32);
  fpHex = hexs(dg, 8);
}

static void wrap(const String& t) {
  lines.clear();
  String cur; int i = 0, n = t.length();
  while (i < n) {
    int j = t.indexOf(' ', i); if (j < 0) j = n;
    String w = t.substring(i, j); i = j + 1;
    while ((int)w.length() > COLS) {
      if (cur.length()) { lines.push_back(cur); cur = ""; }
      lines.push_back(w.substring(0, COLS)); w = w.substring(COLS);
    }
    if (cur.length() && (int)(cur.length() + 1 + w.length()) > COLS) { lines.push_back(cur); cur = ""; }
    if (cur.length()) cur += ' ';
    cur += w;
  }
  if (cur.length() || lines.empty()) lines.push_back(cur);
}

// ---- display only (Elektron style: mono + one orange accent, big blocky text, inverse plates) ----
static const char* resWord = nullptr;   // "YES" / "NO" / "TIMEOUT": shown on result screen
static unsigned long resUntil = 0;      // result screen visible until (ms)
static unsigned long resSince = 0;
static const char* resLast = nullptr;   // last result word for idle tile
static void setResult(const char* w, unsigned long ms) { resWord = w; resLast = w; resSince = millis(); resUntil = resSince + ms; }

static void keyIcon(M5GFX& d, int x, int y, uint16_t c, uint16_t bg) {   // 16x8 key glyph
  d.fillCircle(x + 4, y + 4, 4, c); d.fillCircle(x + 4, y + 4, 1, bg);
  d.fillRect(x + 8, y + 3, 8, 2, c); d.fillRect(x + 12, y + 5, 2, 3, c);
}
static void checkIcon(M5GFX& d, int x, int y, uint16_t c) {
  for (int t = 0; t < 4; t++) { d.drawLine(x, y + 8 + t, x + 6, y + 14 + t, c); d.drawLine(x + 6, y + 14 + t, x + 18, y + t, c); }
}
static void crossIcon(M5GFX& d, int x, int y, uint16_t c) {
  for (int t = 0; t < 4; t++) { d.drawLine(x + t, y, x + 14 + t, y + 14, c); d.drawLine(x + 14 + t, y, x + t, y + 14, c); }
}
static void bar(M5GFX& d, const char* l, const char* r, uint16_t fg, uint16_t bg) {   // inverse header plate
  d.fillRect(0, 0, 240, 20, fg); d.setTextSize(2); d.setTextColor(bg, fg);
  d.setCursor(4, 3); d.print(l);
  if (r) { d.setCursor(236 - 12 * strlen(r), 3); d.print(r); }
}

static void draw() {
  auto& d = M5Cardputer.Display;
  const uint16_t BG = BLACK, FG = d.color565(238, 234, 226), OR = d.color565(255, 140, 0);
  const uint16_t DIM = d.color565(120, 120, 116), RD = d.color565(220, 40, 30);
  d.fillScreen(BG);
  d.setTextSize(1);
  unsigned long now = millis();
  if (!haveReq && resWord && now < resUntil) {
    // ---- RESULT ----
    bool to = !strcmp(resWord, "TIMEOUT"), yes = !strcmp(resWord, "YES");
    uint16_t plate = to ? RD : (yes ? FG : BG);
    bar(d, "RESULT", "BLE", FG, BG);
    d.fillRect(0, 24, 240, 78, plate);
    if (!yes && !to) d.drawRect(0, 24, 240, 78, FG);
    uint16_t tc = (yes || to) ? BG : FG;
    if (to) tc = FG;
    int sz = to ? 5 : 7;
    d.setTextSize(sz); d.setTextColor(tc, plate);
    int w = strlen(resWord) * 6 * sz;
    d.setCursor((240 - w) / 2, 24 + (78 - 8 * sz) / 2); d.print(resWord);
    d.setTextSize(2); d.setTextColor(OR, BG);
    d.setCursor(4, 108); d.print(to ? "NO ANSWER" : (yes ? "SIGNED" : "DENIED"));
    d.setTextColor(DIM, BG);
    int left = (resUntil - now + 999) / 1000;
    char t[16]; snprintf(t, sizeof t, "IDLE %ds", left);
    d.setCursor(236 - 12 * strlen(t), 108); d.print(t);
    d.fillRect(0, 131, (int)(240UL * (resUntil - now) / (resUntil - resSince)), 4, to ? RD : OR);
    return;
  }
  if (!haveReq) {
    // ---- IDLE: one big word, two tiles, one tiny line ----
    bar(d, "SIGNER", bleConnected ? "BLE LINK" : "BLE OPEN", FG, BG);
    d.fillRect(0, 23, 240, 68, FG);
    d.fillRect(6, 29, 14, 14, OR);                       // block marker
    d.setTextSize(6); d.setTextColor(BG, FG);
    d.setCursor(30, 40); d.print("READY");
    // tiles
    if (bleConnected) { d.fillRect(0, 95, 118, 20, OR); d.setTextColor(BG, OR); }
    else { d.drawRect(0, 95, 118, 20, FG); d.setTextColor(FG, BG); }
    d.setTextSize(2); d.setCursor(6, 98); d.print(bleConnected ? "BLE LINK" : "BLE OPEN");
    d.drawRect(122, 95, 118, 20, FG);
    d.setTextColor(FG, BG);
    if (resLast) { d.setCursor(128, 98); d.print("LAST "); d.print(resLast); }
    else { keyIcon(d, 128, 101, OR, BG); d.setCursor(152, 98); d.print("KEY OK"); }
    d.setTextSize(1); d.setTextColor(DIM, BG);
    d.setCursor(4, 123); d.print("FP "); d.print(fpHex.substring(0, 8)); d.print("  TEST");
    return;
  }
  // ---- REQUEST ----
  String kd = rKind; kd.toUpperCase();
  int left = (KEY_TIMEOUT_MS - (now - reqStart)) / 1000; if (left < 0) left = 0;
  char tt[8]; snprintf(tt, sizeof tt, "%ds", left);
  bar(d, kd.c_str(), tt, FG, BG);
  d.setTextSize(3); d.setTextColor(FG, BG);
  for (int r = 0; r < TEXT_ROWS && topLine + r < (int)lines.size(); r++) { d.setCursor(2, 24 + r * 24); d.print(lines[topLine + r]); }
  int total = lines.size();
  if (total > TEXT_ROWS) {   // scrollbar
    int th = 72, bh = max(8, th * TEXT_ROWS / total), by = 24 + (th - bh) * topLine / (total - TEXT_ROWS);
    d.drawFastVLine(238, 24, th, DIM); d.fillRect(236, by, 4, bh, OR);
  }
  // id: never cut (up to 64 chars, 2 lines at size 1)
  d.setTextSize(1); d.setTextColor(DIM, BG);
  for (int r = 0; r < 2 && (int)rId.length() > r * 40; r++) { d.setCursor(2, 97 + r * 8); d.print(rId.substring(r * 40, r * 40 + 40)); }
  // hint plates
  d.setTextSize(2);
  if (sawEnd) { d.fillRect(0, 115, 118, 16, FG); d.setTextColor(BG, FG); d.setCursor(6, 116); d.print("BTN = YES"); }
  else { d.drawRect(0, 115, 118, 16, OR); d.setTextColor(OR, BG); d.setCursor(6, 116); d.print(".  MORE"); }
  d.drawRect(122, 115, 118, 16, FG); d.setTextColor(FG, BG); d.setCursor(128, 116); d.print("N = NO");
  d.fillRect(0, 132, (int)(240UL * left / (KEY_TIMEOUT_MS / 1000)), 3, OR);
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
static void err(const char* code, const String& id = "") {
  JsonDocument doc; doc["error"] = code; if (id.length()) doc["id"] = id;
  String o; serializeJson(doc, o); reply(o);
}

static void finish(const char* choice, const char* note) {
  // canonical bytes: "signcheck/v1\n" + v1,kind,id,choice,nonce,iat,exp,text joined by \n
  String body = String("signcheck/v1\nv1\n") + rKind + "\n" + rId + "\n" + choice + "\n" + rNonce + "\n" +
                String((long long)rIat) + "\n" + String((long long)rExp) + "\n" + rText;
  uint8_t sig[64];
  Ed25519::sign(sig, seed, pub, body.c_str(), body.length());
  JsonDocument doc;
  JsonObject m = doc["msg"].to<JsonObject>();
  m["v"] = "v1"; m["kind"] = rKind; m["id"] = rId; m["choice"] = choice; m["nonce"] = rNonce;
  m["iat"] = rIat; m["exp"] = rExp; m["text"] = rText;
  doc["sig"] = b64(sig, 64); doc["fp"] = fpHex;
  String o; serializeJson(doc, o); reply(o);
  lastNote = note; haveReq = false; setResult(!strcmp(choice, "yes") ? "YES" : "NO", 5000); draw();
}

static bool okChars(const String& s, size_t lo, size_t hi, const char* extra) {
  if (s.length() < lo || s.length() > hi) return false;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (!(isalnum((unsigned char)c) || strchr(extra, c))) return false;
  }
  return true;
}

static void handleLine(const String& line) {
  JsonDocument doc;
  if (deserializeJson(doc, line)) { err("bad_json"); return; }
  String cmd = doc["cmd"] | "";
  if (cmd == "pubkey") {
    JsonDocument o; o["pubkey"] = pubB64; o["fp"] = fpHex; o["alg"] = "ed25519"; o["test"] = true;
    String s; serializeJson(o, s); reply(s); return;
  }
  if (cmd != "sign") { err("bad_cmd"); return; }
  if (haveReq) { err("busy", doc["id"] | ""); return; }
  String id = doc["id"] | "";
  if (doc["v"] != "v1") { err("bad_version", id); return; }
  String kind = doc["kind"] | "";
  if (kind != "answer" && kind != "perm" && kind != "go" && kind != "order") { err("bad_kind", id); return; }
  String nonce = doc["nonce"] | "";
  String text = doc["text"] | "";
  if (!okChars(id, 1, 64, "._:@/-")) { err("bad_id", id); return; }
  if (!okChars(nonce, 16, 64, "") ) { err("bad_nonce", id); return; }
  for (size_t i = 0; i < nonce.length(); i++) if (!isxdigit((unsigned char)nonce[i]) || isupper((unsigned char)nonce[i])) { err("bad_nonce", id); return; }
  if (!doc["iat"].is<long long>() || !doc["exp"].is<long long>()) { err("bad_time", id); return; }
  long long iat = doc["iat"], exp = doc["exp"];
  if (iat <= 0 || exp <= iat || exp - iat > 600) { err("bad_time", id); return; }
  if (text.length() < 1 || (int)text.length() > MAX_TEXT) { err("bad_text_len", id); return; }
  for (size_t i = 0; i < text.length(); i++) if ((unsigned char)text[i] < 32 || (unsigned char)text[i] > 126) { err("bad_text_chars", id); return; }
  rKind = kind; rId = id; rNonce = nonce; rText = text; rIat = iat; rExp = exp;
  wrap(rText); topLine = 0; sawEnd = (int)lines.size() <= TEXT_ROWS;
  haveReq = true; reqStart = millis(); armed = false; armAt = reqStart + 1500; draw();
  M5Cardputer.Speaker.tone(2000, 120);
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
  // New BT identity (base MAC from NVS, random, stable): macOS keeps a stale bond for this board's
  // factory address from the original HID firmware (CBError 14 "Peer removed pairing information").
  {
    uint8_t mac[6]; Preferences p; p.begin("signer", false);
    if (p.getBytesLength("basemac") == 6) p.getBytes("basemac", mac, 6);
    else { esp_fill_random(mac, 6); mac[0] = (mac[0] & 0xFE) | 0x02; p.putBytes("basemac", mac, 6); }
    p.end();
    esp_base_mac_addr_set(mac);
  }
  NimBLEDevice::init("Cardputer-signing");
  // Own random static address: macOS keeps a stale bond (CBError 14 "Peer removed pairing information")
  // for the public address of this board from the original HID firmware. New identity = no stale bond.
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

static String readyMsg() {
  JsonDocument o; o["ready"] = FWNAME; o["fp"] = fpHex; o["test"] = true;
  String s; serializeJson(o, s); return s;
}

void setup() {
  auto cfg = M5.config();
  M5Cardputer.begin(cfg, true);
  M5Cardputer.Display.setRotation(1);
  M5Cardputer.Display.setBrightness(128);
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

  if (!haveReq && millis() - lastBeat > 5000) { lastBeat = millis(); Serial.println(readyMsg()); }

  if (haveReq) {
    static unsigned long lastDraw = 0;
    if (millis() - reqStart > KEY_TIMEOUT_MS) {
      err("timeout", rId); lastNote = "last: timeout (denied)"; haveReq = false; setResult("TIMEOUT", 3000); draw(); return;
    }
    if (millis() - lastDraw > 1000) { lastDraw = millis(); draw(); }
  }

  if (!haveReq && resUntil) {   // result screen: tick, then fall back to idle
    static unsigned long lastRes = 0;
    if (millis() >= resUntil) { resUntil = 0; draw(); }
    else if (millis() - lastRes > 500) { lastRes = millis(); draw(); }
  }

  if (haveReq && !armed && millis() >= armAt && !M5Cardputer.Keyboard.isPressed() && !M5Cardputer.BtnA.isPressed()) armed = true;   // released + delay passed
  if (haveReq && armed && M5Cardputer.BtnA.wasPressed()) {   // YES = physical button (BtnA, GPIO0)
    armed = false;                                  // each press must be preceded by a release
    if (sawEnd) { finish("yes", "last: signed yes"); return; }
    draw();
  }
  if (haveReq && armed && M5Cardputer.Keyboard.isChange() && M5Cardputer.Keyboard.isPressed()) {
    armed = false;                                  // each press must be preceded by a release
    auto st = M5Cardputer.Keyboard.keysState();
    for (char c : st.word) {
      if (c == ';' || c == ',') { if (topLine > 0) topLine--; }
      else if (c == '.' || c == '/') { if (topLine + TEXT_ROWS < (int)lines.size()) topLine++; }
      else if (c == 'n') { finish("no", "last: signed no"); return; }
      if (topLine + TEXT_ROWS >= (int)lines.size()) sawEnd = true;
    }
    draw();
  }
}
