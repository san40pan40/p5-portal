#pragma once
// Objects shared by several modules. They are defined once in main.cpp.
#include <WebServer.h>
#include "dns_filter.h"

extern WebServer server;   // HTTP server for the web panel (port 80)
extern DnsFilter dns;      // DNS server with ad blocking (port 53)

// Resets the loop watchdog. Call it in long loop() paths (big lists, uploads, exports). Other tasks: no effect.
void feedWdt();
// Seconds until a new OTA image becomes valid; 0 = valid now. Updates must wait for it (IDF refuses them).
uint32_t verifyWaitSec();
// Call before each planned restart. Marks the running image valid if it waits for its check and runs well.
bool confirmNow();
// Planned restart: confirm the image, plan the uplink drop, flush the log, then restart. Never returns.
void restartNow();
