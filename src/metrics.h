#pragma once
/*
 * Metrics — history for the charts (one sample every 10 s, the last hour) and top-10 tables.
 * Fixed-size buffers only (~6 KB), nothing grows; everything resets on reboot.
 *   sys: CPU load (%, the higher of the two cores), free internal heap (KB), AP clients, router RSSI (dBm, 0 = no link).
 *   /api/hist sends cpu (higher core), ram (% of internal heap in use), cl, rs.
 *   dns: per-interval queries, blocked, failed, average upstream answer time (ms)
 * Top tables use "Space-Saving": 32 counters; a new key replaces the smallest one (count = min + 1).
 */
#include <Arduino.h>

namespace Metrics {

const int INTERVAL_S = 10;
const int POINTS = 360;                          // 1 hour
const int TOP_SLOTS = 32;
const int DOMAIN_LEN = 40;                       // stored domain length incl. the 0; longer = truncated

struct TopDomain { char d[DOMAIN_LEN]; uint32_t n; };
struct TopIp     { uint32_t ip; uint32_t n; };

int chipTemp();                                  // chip temperature in deg C, from the last sample
void loop();                                     // call from loop(): takes a sample every 10 s
// Called by the DNS filter for every query; blocked = the domain if a rule matched
void dnsQuery(uint32_t clientIp, const char *blocked);

// Top-10 in descending order, copied into out; returns how many (entries with n > 0)
int topBlocked(TopDomain out[10]);
int topClients(TopIp out[10]);

// GET /api/hist body (oldest -> newest), given to `out` in chunks of about 1 KB
void writeHist(bool dns, void (*out)(const char *, size_t));

}  // namespace Metrics
