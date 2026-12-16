// SPDX-License-Identifier: BSD-2-Clause-Patent
// Erhai cover identification is supplied by the magnetic keyboard driver.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace sm8750bt {

struct ErhaiCoverMtu {
  // #287: the macOS 27.3 HID parser received 516 bytes at MTU 517 and
  // all 567 at MTU 512 on one KA030. The truncating layer is unknown.
  static constexpr uint16_t kCeiling = 512;
  static constexpr uint16_t kNone = 0xffffu;
  uint16_t bound = kNone;
  uint16_t txStart = kNone;
  bool statsPending = true;
  // Called only by the committed RX path at a successful LE connection.
  int (*select)(const uint8_t *) = nullptr;
  uint64_t noService = 0, noPeer = 0, reversed = 0, different = 0;
  uint64_t links = 0, matches = 0, seen = 0;
  uint64_t rxReq = 0, rxRsp = 0, txReq = 0, txRsp = 0;

  static uint16_t word(const uint8_t *p) { return uint16_t(p[0] | (uint16_t(p[1]) << 8)); }

  void reset()
  {
    if (bound != kNone) statsPending = true;
    bound = txStart = kNone;
  }
  void detach(uint16_t h) { if (h == bound) reset(); }

  // Vol 4 Part E 7.7.65: H4 size including indicator, event header and subevent.
  static size_t linkSize(uint8_t sub)
  {
    return sub == 1 ? 22u : sub == 0x0au ? 34u : sub == 0x29u ? 37u : 0u;
  }

  // Finish the trial delivery at a binding boundary. The next packet must
  // see the committed handle, even within a single UART read.
  static bool boundary(const uint8_t *p, size_t n)
  {
    if (p[0] != 4 || n < 3) return false;
    if (p[1] == 0x3e) return n >= 7 && linkSize(p[3]) && !p[4];
    if (p[1] == 0x10) return true;  // Hardware Error
    if (p[1] == 0x0e) return n == 7 && word(p + 4) == 0x0c03 && !p[6];
    return n >= 6 && !p[3] && (p[1] == 5 || p[1] == 3 || p[1] == 0x2c);
  }

  void control(const uint8_t *p, size_t n)
  {
    if (p[1] == 0x10 || p[1] == 0x0e) { reset(); return; }
    if (p[1] != 0x3e) { detach(word(p + 4) & 0x0fffu); return; }
    const uint16_t h = word(p + 5);
    detach(h & 0x0fffu);  // A new connection can recycle an old handle.
    // Core 6.1 Vol 4 E 7.7.65.1 and 7.7.65.10: only Enhanced events
    // can report a resolved identity address (types 2 and 3).
    if (n != linkSize(p[3]) || h > 0x0effu || p[7] != 0 || p[8] > (p[3] == 1 ? 1 : 3)) return;
    ++links;
    statsPending = true;
    const int status = select ? select(p + 9) : -3;
    if (status != 1) {
      if (status == -1) ++noPeer;
      else if (status == -2) ++reversed;
      else if (status == 0) ++different;
      else ++noService;
      return;
    }
    reset();
    bound = h;
    ++matches;
  }

  // Vol 4 Part E 5.4.2, Vol 3 Part F 3.4.2. Only a complete single-ACL
  // ATT Exchange MTU PDU on fixed CID 4. Upstream normalizes LE TX PB first.
  static bool exchange(const uint8_t *p, bool rx)
  {
    return p[0] == 2 && (p[2] & 0xf0u) == (rx ? 0x20u : 0u) &&
           word(p + 3) == 7 && word(p + 5) == 3 && word(p + 7) == 4 &&
           (p[9] == 2 || p[9] == 3);
  }

  bool targetRx(const uint8_t *p) const
  {
    return bound != kNone && (word(p + 1) & 0x0fffu) == bound && exchange(p, true);
  }

  // Account only for whole frames consumed, never tentative TTY writes.
  void received(const uint8_t *p)
  {
    if (!exchange(p, true)) return;
    ++seen;
    statsPending = true;
    if ((word(p + 1) & 0x0fffu) == bound && word(p + 10) > kCeiling)
      ++(p[9] == 2 ? rxReq : rxRsp);
  }

  void transmit(uint8_t *p, size_t n)
  {
    if (n != 12 || !exchange(p, false)) return;
    ++seen;
    statsPending = true;
    if (txStart != bound || word(p + 1) != bound || word(p + 10) <= kCeiling) return;
    p[10] = uint8_t(kCeiling);
    p[11] = uint8_t(kCeiling >> 8);
    ++(p[9] == 2 ? txReq : txRsp);
  }
};

}  // namespace sm8750bt
