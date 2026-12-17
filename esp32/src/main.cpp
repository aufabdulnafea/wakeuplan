// WakeUpLan agent: sits on a LAN, dials out to a WakeUpLan server over a WebSocket and does its LAN work there:
// magic packets, TCP probes, an ARP scan of its /24, and relaying TCP streams for SSH. See agent.go for the protocol.
#include <Arduino.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <WebServer.h>
#include <WebSocketsClient.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <deque>
#include <lwip/etharp.h>
#include <lwip/sockets.h>
#include <lwip/priv/tcpip_priv.h>  // tcpip_api_call

#ifndef AGENT_VERSION
#define AGENT_VERSION "dev"
#endif
#if CONFIG_IDF_TARGET_ESP32C3
#define CHIP "ESP32-C3"
#elif CONFIG_IDF_TARGET_ESP32S3
#define CHIP "ESP32-S3"
#else
#define CHIP "ESP32"
#endif
#ifndef BOOT_PIN  // the board variant usually names it
#define BOOT_PIN 0
#endif

// The CA bundle ESP-IDF builds in: the agent checks the server's certificate like a browser does.
extern const uint8_t caStart[] asm("_binary_x509_crt_bundle_start");
extern const uint8_t caEnd[] asm("_binary_x509_crt_bundle_end");

Preferences prefs;
WebServer web(80);
WebSocketsClient ws;
String ssid, pass, agentLink;  // saved in NVS
bool online = false;
uint32_t apUntil = 0;     // the setup hotspot turns off at this millis(); 0 = off

// ---- setup: Improv over USB, a page on the LAN or the hotspot ----

void save(const String& s, const String& p, const String& l) {
  prefs.putString("ssid", s);
  prefs.putString("pass", p);
  prefs.putString("link", l);
}

// Improv Serial (https://www.improv-wifi.com/serial/): ESP Web Tools sends the Wi-Fi over the USB cable with it.
void improvSend(uint8_t type, const uint8_t* data, uint8_t len) {
  uint8_t h[9] = {'I', 'M', 'P', 'R', 'O', 'V', 1, type, len}, sum = 0;
  for (uint8_t b : h) sum += b;
  for (int i = 0; i < len; i++) sum += data[i];
  Serial.write(h, 9);
  Serial.write(data, len);
  Serial.write(sum);
  Serial.write('\n');
}

void improvState(uint8_t state) { improvSend(1, &state, 1); }
void improvError(uint8_t err) { improvSend(2, &err, 1); }

// improvResult answers RPC command cmd with a list of strings.
void improvResult(uint8_t cmd, std::initializer_list<String> strs) {
  uint8_t d[256], n = 2;
  for (const String& x : strs) {
    if (n + 1 + x.length() > sizeof d) break;
    d[n++] = x.length();
    memcpy(d + n, x.c_str(), x.length());
    n += x.length();
  }
  d[0] = cmd;
  d[1] = n - 2;
  improvSend(4, d, n);
}

void improvURL(uint8_t cmd) { improvResult(cmd, {"http://" + WiFi.localIP().toString() + "/"}); }

void improvRPC(const uint8_t* d, uint8_t len) {
  if (len < 2 || d[1] != len - 2) return improvError(1);
  switch (d[0]) {
    case 1: {  // Wi-Fi settings: ssid_len ssid pass_len pass
      uint8_t sl = d[2], pl = len > 3 + sl ? d[3 + sl] : 0;
      if (!sl || 4 + sl + pl > len) return improvError(1);
      String s((const char*)d + 3, sl), p((const char*)d + 4 + sl, pl);
      improvState(3);  // provisioning
      WiFi.begin(s.c_str(), p.c_str());
      for (int i = 0; i < 60 && WiFi.status() != WL_CONNECTED; i++) delay(250);
      if (WiFi.status() != WL_CONNECTED) {
        improvState(2);
        return improvError(3);  // unable to connect
      }
      ssid = s, pass = p;
      save(ssid, pass, agentLink);
      improvError(0);
      improvState(4);  // provisioned
      return improvURL(1);
    }
    case 2:  // current state
      if (WiFi.status() != WL_CONNECTED) return improvState(2);
      improvState(4);
      return improvURL(2);
    case 3:  // device info
      return improvResult(3, {"WakeUpLan agent", AGENT_VERSION, CHIP, "WakeUpLan agent"});
    case 4: {  // Wi-Fi networks, then an empty result
      int n = WiFi.scanNetworks();
      for (int i = 0; i < n; i++) improvResult(4, {WiFi.SSID(i), String(WiFi.RSSI(i)), WiFi.encryptionType(i) == WIFI_AUTH_OPEN ? "NO" : "YES"});
      return improvResult(4, {});
    }
  }
  improvError(2);  // unknown command
}

void improvLoop() {
  static uint8_t buf[9 + 256 + 1];
  static size_t pos = 0;
  while (Serial.available()) {
    uint8_t b = Serial.read();
    if (pos < 6 && b != "IMPROV"[pos] || pos == 6 && b != 1) {  // not Improv: start over
      pos = b == 'I';
      buf[0] = b;
      continue;
    }
    buf[pos++] = b;
    if (pos < 9 || pos < 9 + buf[8] + 1) continue;
    uint8_t sum = 0;
    for (size_t i = 0; i < pos - 1; i++) sum += buf[i];
    if (sum == b && buf[7] == 3) improvRPC(buf + 9, buf[8]);
    else if (sum != b) improvError(1);
    pos = 0;
  }
}

const char page[] PROGMEM = R"(<!doctype html><meta name=viewport content="width=device-width"><title>WakeUpLan agent</title>
<style>body{font:16px system-ui;max-width:28em;margin:2em auto;padding:0 1em}input{display:block;width:100%;margin:.3em 0 1em;padding:.5em;box-sizing:border-box}button{padding:.6em 1.2em}</style>
<h1>WakeUpLan agent</h1><form method=post action=/save>
<label>Agent link, from WakeUpLan's Settings &rarr; Agents<input name=link required placeholder="https://wakeuplan.example.com/agent#..." autocomplete=off></label>
<label>Wi-Fi name <small>(empty: keep the current one)</small><input name=ssid autocomplete=off></label>
<label>Wi-Fi password<input name=pass type=password autocomplete=off></label>
<button>Save and restart</button></form>)";

void startWeb() {
  web.on("/", HTTP_GET, [] { web.send(200, "text/html", page); });
  web.on("/save", HTTP_POST, [] {
    String l = web.arg("link"), s = web.arg("ssid");
    l.trim();
    s.trim();
    if (!(l.startsWith("https://") || l.startsWith("http://")) || l.indexOf("/agent#") < 0) {
      web.send(400, "text/plain", "That isn't an agent link. Copy it from WakeUpLan: Settings > Agents > Add agent.");
      return;
    }
    if (s.length()) save(s, web.arg("pass"), l);
    else save(ssid, pass, l);
    web.send(200, "text/plain", "Saved. The agent restarts and connects; it shows as Online in WakeUpLan within a minute.");
    delay(500);
    ESP.restart();
  });
  web.begin();
}

void startHotspot() {
  char name[20], pw[11];
  uint8_t mac[6];
  WiFi.macAddress(mac);
  snprintf(name, sizeof name, "WakeUpLan-%02X%02X", mac[4], mac[5]);
  const char* abc = "abcdefghjkmnpqrstuvwxyz23456789";
  for (int i = 0; i < 10; i++) pw[i] = abc[esp_random() % 31];
  pw[10] = 0;
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(name, pw);
  apUntil = millis() + 15 * 60 * 1000;
  Serial.printf("\nSetup hotspot %s, password %s: join it and open http://192.168.4.1\n", name, pw);
}

// ---- requests from the server ----

void reply(JsonDocument& d) {
  String s;
  serializeJson(d, s);
  ws.sendTXT(s);
}

void replyErr(int id, const char* err) {
  JsonDocument d;
  d["id"] = id;
  d["err"] = err;
  reply(d);
}

IPAddress subnetBroadcast() {
  IPAddress ip = WiFi.localIP(), m = WiFi.subnetMask();
  return IPAddress(ip[0] | ~m[0], ip[1] | ~m[1], ip[2] | ~m[2], ip[3] | ~m[3]);
}

void wake(int id, const char* macS, const char* bcast) {
  uint8_t mac[6], pkt[102];
  if (sscanf(macS, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) != 6) {
    replyErr(id, "bad MAC address");
    return;
  }
  memset(pkt, 0xff, 6);
  for (int i = 0; i < 16; i++) memcpy(pkt + 6 + i * 6, mac, 6);
  IPAddress to[2] = {subnetBroadcast(), IPAddress(255, 255, 255, 255)};
  int n = 2;
  if (bcast && *bcast) n = to[0].fromString(bcast) ? 1 : 0;
  if (!n) {
    replyErr(id, "bad broadcast address");
    return;
  }
  WiFiUDP udp;
  for (int i = 0; i < n; i++)
    for (int port : {9, 7}) {
      udp.beginPacket(to[i], port);
      udp.write(pkt, sizeof pkt);
      udp.endPacket();
    }
  JsonDocument d;
  d["id"] = id;
  reply(d);
}

// Probes connect without blocking, a few sockets at a time, so status checks for many devices never stall the relay.
struct Probe {
  int id;
  uint32_t host, ms;
  std::vector<int> ports, open, refused;
  size_t next = 0;
  int busy = 0;
};
struct Check {
  Probe* p;
  int port, fd;
  uint32_t until;
};
std::deque<Probe*> probes;
std::vector<Check> checks;
const size_t maxChecks = 6;  // lwIP has only ~16 sockets

int connectStart(uint32_t host, int port) {
  int fd = lwip_socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  lwip_fcntl(fd, F_SETFL, lwip_fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
  sockaddr_in a = {};
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  a.sin_addr.s_addr = host;
  lwip_connect(fd, (sockaddr*)&a, sizeof a);  // EINPROGRESS
  return fd;
}

// connectResult is 1 when connected, 0 when refused, -1 while pending, -2 on another error.
int connectResult(int fd) {
  fd_set w;
  FD_ZERO(&w);
  FD_SET(fd, &w);
  timeval tv = {0, 0};
  if (lwip_select(fd + 1, nullptr, &w, nullptr, &tv) <= 0) return -1;
  int err = 0;
  socklen_t l = sizeof err;
  lwip_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
  if (err == 0) return 1;
  return err == ECONNREFUSED || err == ECONNRESET ? 0 : -2;
}

void runProbes() {
  for (size_t i = 0; i < checks.size();) {
    Check& c = checks[i];
    int r = connectResult(c.fd);
    if (r == -1 && (int32_t)(millis() - c.until) < 0) {
      i++;
      continue;
    }
    if (r == 1) c.p->open.push_back(c.port);
    if (r == 0) c.p->refused.push_back(c.port);
    lwip_close(c.fd);
    c.p->busy--;
    checks.erase(checks.begin() + i);
  }
  for (Probe* p : probes)
    while (checks.size() < maxChecks && p->next < p->ports.size()) {
      int port = p->ports[p->next++];
      int fd = connectStart(p->host, port);
      if (fd < 0) {
        p->next--;
        break;
      }
      checks.push_back({p, port, fd, millis() + p->ms});
      p->busy++;
    }
  while (!probes.empty() && probes.front()->next == probes.front()->ports.size() && probes.front()->busy == 0) {
    Probe* p = probes.front();
    probes.pop_front();
    JsonDocument d;
    d["id"] = p->id;
    for (int x : p->open) d["open"].add(x);
    for (int x : p->refused) d["refused"].add(x);
    reply(d);
    delete p;
  }
}

// Scan: ARP for every address of our /24, 8 at a time since lwIP's ARP table is small.
struct ArpCall {
  tcpip_api_call_data call;
  uint32_t base;
  int from;
  bool read;
  bool got[8];
  uint8_t mac[8][6];
};
err_t arpFn(tcpip_api_call_data* c) {
  ArpCall* a = (ArpCall*)c;
  netif* nif = netif_default;
  if (!nif) return ERR_IF;
  for (int i = 0; i < 8 && a->from + i < 255; i++) {
    ip4_addr_t ip;
    ip.addr = htonl(a->base | (a->from + i));
    if (!a->read) {
      etharp_request(nif, &ip);
      continue;
    }
    eth_addr* e;
    const ip4_addr_t* got;
    a->got[i] = etharp_find_addr(nif, &ip, &e, &got) >= 0;
    if (a->got[i]) memcpy(a->mac[i], e->addr, 6);
  }
  return ERR_OK;
}

int scanID = 0, scanNext = 0;
uint32_t scanAt = 0;
JsonDocument scanDoc;

void runScan() {
  if (!scanID || (int32_t)(millis() - scanAt) < 0) return;
  uint32_t self = ntohl((uint32_t)WiFi.localIP());
  ArpCall a = {};
  a.base = self & 0xffffff00;
  if (scanNext > 0) {  // read the batch asked for 500 ms ago
    a.from = scanNext;
    a.read = true;
    tcpip_api_call(arpFn, &a.call);
    for (int i = 0; i < 8 && scanNext + i < 255; i++) {
      uint32_t ip = a.base | (scanNext + i);
      if (!a.got[i] || ip == self) continue;
      char ipS[16], macS[18];
      IPAddress(htonl(ip)).toString().toCharArray(ipS, sizeof ipS);
      snprintf(macS, sizeof macS, "%02x:%02x:%02x:%02x:%02x:%02x", a.mac[i][0], a.mac[i][1], a.mac[i][2], a.mac[i][3], a.mac[i][4], a.mac[i][5]);
      JsonObject h = scanDoc["hosts"].add<JsonObject>();
      h["IP"] = ipS;
      h["MAC"] = macS;
    }
    scanNext += 8;
  } else {
    scanNext = 1;
  }
  if (scanNext >= 255) {
    scanDoc["id"] = scanID;
    reply(scanDoc);
    scanDoc.clear();
    scanID = scanNext = 0;
    return;
  }
  a.from = scanNext;
  a.read = false;
  tcpip_api_call(arpFn, &a.call);
  scanAt = millis() + 500;
}

// Relay: TCP streams the server's SSH client talks through.
const int maxStreams = 2;
struct Relay {
  uint8_t sid;
  int fd;
} streams[maxStreams];

void closeStream(int i, bool tell) {
  if (!streams[i].sid) return;
  lwip_close(streams[i].fd);
  if (tell) {
    JsonDocument d;
    d["op"] = "close";
    d["sid"] = streams[i].sid;
    reply(d);
  }
  streams[i].sid = 0;
}

void dial(int id, const char* host, int port, uint8_t sid) {
  int slot = -1;
  for (int i = 0; i < maxStreams; i++)
    if (!streams[i].sid) slot = i;
  IPAddress ip;
  if (slot < 0 || !sid || !ip.fromString(host)) {
    replyErr(id, slot < 0 ? "the agent has too many open connections" : "bad address");
    return;
  }
  // shortcut: waits up to 3 s for the connection, stalling other requests; fine for the rare SSH action.
  int fd = connectStart((uint32_t)ip, port), r = -1;
  for (uint32_t until = millis() + 3000; fd >= 0 && r == -1 && (int32_t)(millis() - until) < 0; delay(5)) r = connectResult(fd);
  if (r != 1) {
    if (fd >= 0) lwip_close(fd);
    replyErr(id, r == 0 ? "connection refused" : "connection timed out");
    return;
  }
  streams[slot] = {sid, fd};
  JsonDocument d;
  d["id"] = id;
  reply(d);
}

void runStreams() {
  static uint8_t buf[1 + 1024];
  for (int i = 0; i < maxStreams; i++) {
    if (!streams[i].sid) continue;
    int n = lwip_recv(streams[i].fd, buf + 1, sizeof buf - 1, MSG_DONTWAIT);
    if (n > 0) {
      buf[0] = streams[i].sid;
      ws.sendBIN(buf, 1 + n);
    } else if (n == 0 || errno != EAGAIN) {
      closeStream(i, true);
    }
  }
}

void onText(uint8_t* p, size_t len) {
  JsonDocument m;
  if (deserializeJson(m, p, len)) return;
  int id = m["id"] | 0;
  const char* op = m["op"] | "";
  if (!strcmp(op, "wake")) {
    wake(id, m["mac"] | "", m["bcast"] | "");
  } else if (!strcmp(op, "probe")) {
    IPAddress ip;
    if (!ip.fromString(m["host"] | "") || probes.size() >= 32) {
      replyErr(id, "bad probe");
      return;
    }
    Probe* pr = new Probe{id, (uint32_t)ip, (uint32_t)constrain(m["ms"] | 800, 100, 5000)};
    for (int x : m["ports"].as<JsonArray>())
      if (x > 0 && x < 65536 && pr->ports.size() < 32) pr->ports.push_back(x);
    probes.push_back(pr);
  } else if (!strcmp(op, "scan")) {
    if (scanID) {
      replyErr(id, "already scanning");
      return;
    }
    scanID = id;
    scanAt = millis();
  } else if (!strcmp(op, "dial")) {
    dial(id, m["host"] | "", m["port"] | 0, m["sid"] | 0);
  } else if (!strcmp(op, "close")) {
    for (int i = 0; i < maxStreams; i++)
      if (streams[i].sid == (m["sid"] | 0)) closeStream(i, false);
  } else {
    replyErr(id, "unknown op");
  }
}

void onWS(WStype_t type, uint8_t* p, size_t len) {
  switch (type) {
    case WStype_CONNECTED: {
      online = true;
      IPAddress ip = WiFi.localIP();
      char net[20];
      snprintf(net, sizeof net, "%d.%d.%d.0/24", ip[0], ip[1], ip[2]);
      JsonDocument d;
      d["op"] = "hello";
      d["net"] = net;
      d["ver"] = AGENT_VERSION;
      reply(d);
      Serial.println("Connected to WakeUpLan.");
      break;
    }
    case WStype_DISCONNECTED:
      if (online) Serial.println("Disconnected from WakeUpLan; retrying.");
      online = false;
      for (int i = 0; i < maxStreams; i++) closeStream(i, false);
      break;
    case WStype_TEXT:
      onText(p, len);
      break;
    case WStype_BIN:
      for (int i = 0; len > 1 && i < maxStreams; i++)
        if (streams[i].sid == p[0])
          for (size_t off = 1; off < len;) {
            int n = lwip_send(streams[i].fd, p + off, len - off, 0);
            if (n <= 0) {
              closeStream(i, true);
              break;
            }
            off += n;
          }
      break;
    default:
      break;
  }
}

// connect parses https://host[:port][/path]/agent#token and dials the server.
bool connect() {
  int hash = agentLink.indexOf('#'), scheme = agentLink.indexOf("://");
  if (hash < 0 || scheme < 0) return false;
  bool tls = agentLink.startsWith("https");
  String rest = agentLink.substring(scheme + 3, hash), token = agentLink.substring(hash + 1);
  int slash = rest.indexOf('/');
  String hostport = rest.substring(0, slash), path = rest.substring(slash);
  int colon = hostport.indexOf(':');
  String host = colon < 0 ? hostport : hostport.substring(0, colon);
  uint16_t port = colon < 0 ? (tls ? 443 : 80) : hostport.substring(colon + 1).toInt();
  static String hdr;  // the library keeps the pointer
  hdr = "Authorization: Bearer " + token;
  if (tls) ws.beginSslWithBundle(host.c_str(), port, path.c_str(), caStart, caEnd - caStart, "");
  else ws.begin(host.c_str(), port, path.c_str(), "");
  ws.setExtraHeaders(hdr.c_str());
  ws.setReconnectInterval(5000);
  ws.onEvent(onWS);
  return true;
}

void setup() {
  Serial.begin(115200);
  pinMode(BOOT_PIN, INPUT_PULLUP);
  prefs.begin("wakeuplan");
  ssid = prefs.getString("ssid");
  pass = prefs.getString("pass");
  agentLink = prefs.getString("link");
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);  // a sleeping radio misses requests and drops broadcasts
  if (ssid.length()) WiFi.begin(ssid.c_str(), pass.c_str());
  else startHotspot();
  if (agentLink.length() && connect()) Serial.println("WakeUpLan agent " AGENT_VERSION ": connecting to the server.");
  else startWeb(), Serial.println("WakeUpLan agent " AGENT_VERSION ": not set up. Open its page to paste the agent link.");
}

void loop() {
  improvLoop();
  web.handleClient();
  if (agentLink.length()) {
    ws.loop();
    runProbes();
    runScan();
    runStreams();
  }
  if (apUntil && (int32_t)(millis() - apUntil) > 0) {
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_STA);
    apUntil = 0;
    Serial.println("Setup hotspot off.");
  }
  // Hold BOOT for 5 s: forget Wi-Fi and the link, and start setup again.
  static uint32_t down = 0;
  if (digitalRead(BOOT_PIN) == LOW) {
    if (!down) down = millis() | 1;
    if (millis() - down > 5000) {
      prefs.clear();
      Serial.println("Reset: Wi-Fi and agent link erased.");
      delay(200);
      ESP.restart();
    }
  } else {
    down = 0;
  }
  delay(1);
}
