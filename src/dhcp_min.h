#pragma once
/*
 * DhcpMin — pure parser for the host name in a DHCP client message.
 * Input: one Ethernet II frame. No allocation, no globals. All reads stay inside the frame length.
 */
#include <stdint.h>
#include <string.h>

namespace DhcpMin {

constexpr uint8_t HOST_LEN = 32;   // buffer size, with the end byte

// Return true if the frame is a DHCP DISCOVER or REQUEST with a usable host name (option 12).
// mac = source MAC of the frame. name = printable ASCII only, at most 31 characters.
inline bool hostName(const uint8_t *b, uint16_t len, uint8_t *mac, char *name) {
  if (len < 14 + 20 + 8) return false;
  if (b[12] != 0x08 || b[13] != 0x00) return false;        // not IPv4
  const uint8_t *ip = b + 14;
  if ((ip[0] >> 4) != 4 || ip[9] != 17) return false;      // UDP only
  const unsigned ihl = (ip[0] & 0x0F) * 4u;
  if (ihl < 20 || (ip[6] & 0x1F) || ip[7]) return false;   // fragment: no UDP header
  const unsigned udp = 14 + ihl;
  if (udp + 8 + 240 > len) return false;                   // too short for BOOTP and the cookie
  if (((ip[ihl + 2] << 8) | ip[ihl + 3]) != 67) return false;   // server port
  const uint8_t *d = b + udp + 8;                          // BOOTP start
  const unsigned dlen = len - (udp + 8);
  if (d[0] != 1) return false;                             // BOOTREQUEST
  if (d[236] != 99 || d[237] != 130 || d[238] != 83 || d[239] != 99) return false;   // magic cookie
  bool okType = false, found = false;
  char tmp[HOST_LEN];
  unsigned i = 240;
  while (i < dlen) {
    const uint8_t code = d[i++];
    if (code == 255) break;
    if (code == 0) continue;
    if (i >= dlen) return false;
    const unsigned l = d[i++];
    if (i + l > dlen) return false;                        // option runs outside the frame
    if (code == 53 && l == 1) okType = d[i] == 1 || d[i] == 3;   // DISCOVER or REQUEST
    if (code == 12) {
      unsigned n = 0;
      for (unsigned k = 0; k < l && n < HOST_LEN - 1; k++)
        if (d[i + k] >= 0x20 && d[i + k] < 0x7F) tmp[n++] = (char)d[i + k];
      tmp[n] = 0;
      while (n > 0 && tmp[n - 1] == ' ') tmp[--n] = 0;     // trailing spaces
      found = n > 0;
    }
    i += l;
  }
  if (!okType || !found) return false;
  memcpy(mac, b + 6, 6);
  memcpy(name, tmp, HOST_LEN);
  return true;
}

}  // namespace DhcpMin
