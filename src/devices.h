#pragma once
/*
 * Devices — clients of the access point and the devices the user remembered.
 * A remembered device has a name and an access mode.
 * A client without a record is new: it reads as mode 1 (no internet) until the user allows it.
 * Modes 1 and 2 are stored here. The Guard hook and the DNS filter enforce them.
 *
 * All changes run in loopTask. modeForIp() is safe to call from other tasks.
 */
#include <Arduino.h>
#include "devices_blob.h"

namespace Devices {

enum Mode : uint8_t { NORMAL = 0, NO_INTERNET = 1, ALLOWED_ONLY = 2 };

using Known = DevBlob::Rec;
constexpr uint8_t MAX_KNOWN = DevBlob::MAX;

struct Client {
  uint8_t  mac[6];
  uint32_t ip;        // lwIP byte order (first octet in the low byte), 0 = no lease yet
  int8_t   rssi;
  uint32_t sinceMs;   // millis() when the client was first seen
};

void begin();         // load the remembered devices from NVS
void loop();          // every 5 s: join the station list with the DHCP leases

// ---- Remembered devices ----
uint8_t knownCount();
const Known &known(uint8_t i);
int  findKnown(const uint8_t *mac);                       // index or -1
bool remember(const uint8_t *mac, const char *name, uint8_t mode = 0);   // false: full or MAC known; empty name = host name
bool rename(const uint8_t *mac, const char *name);
bool forget(const uint8_t *mac);
bool setMode(const uint8_t *mac, uint8_t mode);
bool parseMac(const char *s, uint8_t *mac);              // "AA:BB:CC:DD:EE:FF"

// ---- Connected clients ----
uint8_t       clientCount();
const Client &client(uint8_t i);
bool          kick(const uint8_t *mac);                   // deauth only: the client can rejoin at once

// ---- DHCP host names (RAM only) ----
void        postHostName(const uint8_t *mac, const char *name);   // Wi-Fi task: queue only, never blocks
const char *hostName(const uint8_t *mac);                         // or nullptr
bool        isOnline(const uint8_t *mac);
uint32_t    lastSeenMs(const uint8_t *mac);                       // millis() of the last refresh that saw it, 0 = never

// ---- Name to show ----
const char *displayName(const uint8_t *mac);              // user name, else host name, else "" (never nullptr)

// ---- By IP (last byte of the AP subnet) ----
const char *nameForIp(uint32_t ip);                       // name of a remembered device, or nullptr
bool        isNewIp(uint32_t ip);                         // a connected client with no record
uint8_t     modeForIp(uint32_t ip);
uint8_t     modeForMac(const uint8_t *mac, uint32_t *ip); // lock-free, for the Wi-Fi RX hook; unknown MAC = 1; ip = lease or 0

}  // namespace Devices
