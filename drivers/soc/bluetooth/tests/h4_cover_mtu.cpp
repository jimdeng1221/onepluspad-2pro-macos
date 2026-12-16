// SPDX-License-Identifier: BSD-2-Clause-Patent
// Synthetic UART and H4 packets, real Pogo parser, cover selector and v0.11 shim.
#ifdef NDEBUG
#error "The H4 replay requires assertions."
#endif
#include "ErhaiBtHciShim.h"
#include "PogoProtocol.h"
#include "CoverPeer.h"
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {
using Bytes = std::vector<uint8_t>;
using sm8750bt::ErhaiBtHciShim;
const Bytes keyboard = {1, 1, 2, 3, 4, 5, 0xc6};
const Bytes other = {1, 1, 2, 3, 4, 6, 0xc6};
constexpr uint16_t link = 0x204, second = 0x305;
const Bytes completed = {4, 0x13, 5, 1, 4, 2, 1, 0};
Bytes operator+(Bytes a, const Bytes &b) { a.insert(a.end(), b.begin(), b.end()); return a; }
Bytes changed(Bytes b, size_t i, uint8_t v) { b.at(i) = v; return b; }
Bytes le(uint16_t v) { return {uint8_t(v), uint8_t(v >> 8)}; }

void same(const Bytes &actual, const Bytes &expected, int line)
{
  if (actual == expected) return;
  size_t i = 0;
  while (i < std::min(actual.size(), expected.size()) && actual[i] == expected[i]) ++i;
  std::fprintf(stderr, "h4_cover_mtu:%d: bytes differ at %zu (got %zu bytes, expected %zu)\n",
               line, i, actual.size(), expected.size());
  std::abort();
}
#define CHECK_BYTES(a, b) same((a), (b), __LINE__)

Bytes cmd(uint16_t op, const Bytes &params)
{
  return Bytes{1} + le(op) + Bytes{uint8_t(params.size())} + params;
}
Bytes cc(uint16_t op, uint8_t status = 0)
{
  return Bytes{4, 0x0e, 4, 1} + le(op) + Bytes{status};
}
Bytes status(uint16_t op, uint8_t code = 0)
{
  return Bytes{4, 0x0f, 4, code, 1} + le(op);
}
Bytes adv(bool extended = true, Bytes peer = keyboard)
{
  constexpr char text[] = "OnePlus Pad 2 Pro Keyboard";
  const Bytes ad = Bytes{sizeof(text), 9} + Bytes(text, text + sizeof(text) - 1);
  Bytes ev = extended ? Bytes{4, 0x3e, 0, 13, 1, 0x1b, 0} : Bytes{4, 0x3e, 0, 2, 1, 4};
  ev = ev + peer;
  if (extended) ev = ev + Bytes{1, 0, 0xff, 0x7f, 0xd8, 0, 0, 0} + Bytes(6, 0);
  ev = ev + Bytes{uint8_t(ad.size())} + ad;
  if (!extended) ev.push_back(0xd8);
  ev[2] = uint8_t(ev.size() - 3);
  return ev;
}
Bytes create(bool extended, bool filter)
{
  // Under filter policy 1 the Create command's peer address is ignored.
  const Bytes peer = filter ? Bytes(7, 0) : keyboard;
  const Bytes scan = {0x30, 0, 0x20, 0};
  const Bytes params = {12, 0, 24, 0, 0, 0, 0x90, 1, 0, 0, 0, 0};
  if (extended) return cmd(0x2043, Bytes{uint8_t(filter), 0} + peer + Bytes{1} + scan + params);
  return cmd(0x200d, scan + Bytes{uint8_t(filter)} + peer + Bytes{0} + params);
}
Bytes connected(uint16_t h = link, Bytes peer = keyboard, uint8_t sub = 10)
{
  Bytes ev = Bytes{4, 0x3e, 0, sub, 0} + le(h) + Bytes{0} + peer;
  if (sub != 1) ev.resize(27);
  ev = ev + Bytes{12, 0, 0, 0, 0x90, 1, 0};
  if (sub == 0x29) ev = ev + Bytes{0xff, 0xff, 0xff};
  ev[2] = uint8_t(ev.size() - 3);
  return ev;
}
Bytes disconnected(uint16_t h = link)
{
  return Bytes{4, 5, 4, 0} + le(h) + Bytes{0x13};
}
Bytes acl(uint16_t h, const Bytes &payload)
{
  return Bytes{2} + le(h) + le(uint16_t(payload.size())) + payload;
}
Bytes mtu(bool rx, uint8_t op, uint16_t size, uint16_t h = link)
{
  return acl(uint16_t(h | (rx ? 0x2000 : 0)), Bytes{3, 0, 4, 0, op} + le(size));
}

Bytes identity(const Bytes &peer, uint8_t brand = 2, bool heartbeat = false)
{
  assert(peer.size() == 7);  // HCI address type followed by six wire octets.
  Bytes d = heartbeat ? Bytes{5, 2, 0, brand} : Bytes{1, 2, brand};
  return d + Bytes(peer.begin() + 1, peer.end()) + Bytes{0, 0x40, 0};
}

Bytes pogo(const Bytes &d, uint8_t cmd = 0x2f, uint8_t src = erhaiwire::cover, uint8_t dst = erhaiwire::host)
{
  assert(d.size() <= 255);
  const auto frame = Bytes{0xf1, src, dst, cmd, uint8_t(d.size())} + d;
  const auto crc = erhaiwire::crc16(frame.data(), frame.size());
  return Bytes(8, 0x55) + frame + Bytes{uint8_t(crc >> 8), uint8_t(crc), 0xfe, 0xaa, 0xaa, 0xaa, 0xaa};
}

// Mirror the pump's raw retention, drain order and retries. Check equality only
// against the bytes accepted by the TTY and the frames offered to the UART.
struct Replay {
  ErhaiBtHciShim shim;
  erhaiwire::Parser parser{};
  erhaiwire::CoverPeer cover{};
  Bytes raw;
  size_t step = 32768, space = 32768;

  explicit Replay(bool attached = true)
  {
    if (attached) assert(feed(pogo(identity(keyboard))) == 1);
    shim.cover.select = [](const uint8_t *p) {
      assert(active);
      return active->match(p);
    };
  }

  unsigned feed(const Bytes &stream)
  {
    unsigned count = 0;
    for (const auto b : stream) if (parser.push(b)) {
      cover.observe(parser.frame);
      ++count;
    }
    return count;
  }

  // In the single-threaded harness each Replay has its own keyboard service.
  inline static const erhaiwire::CoverPeer *active = nullptr;
  Bytes rx(const Bytes &in = {})
  {
    assert(!active);
    active = &cover;
    Bytes host;
    size_t pos = 0;
    do {
      const size_t start = host.size();
      const size_t next = std::min(pos + step, in.size());
      raw.insert(raw.end(), in.begin() + pos, in.begin() + next);
      pos = next;
      size_t budget = space;
      auto deliver = [&](const uint8_t *p, size_t n) {
        n = std::min(n, budget);
        host.insert(host.end(), p, p + n);
        budget -= n;
        return n;
      };
      (void)shim.drainHeldRx(deliver);
      if (!shim.rxFramer.pos && shim.rxAvailable()) (void)shim.drainRx(deliver);
      size_t took = 0;
      if (!raw.empty() && (shim.rxFramer.pos || !shim.rxAvailable())) {
        took = shim.forwardRealRx(raw.data(), raw.size(), deliver);
        assert(took <= raw.size());
        raw.erase(raw.begin(), raw.begin() + took);
      }
      if (pos == in.size() && !took && host.size() == start) break;
    } while (pos < in.size() || !raw.empty() || shim.hasDrainableRx());
    active = nullptr;
    return host;
  }

  Bytes tx(const Bytes &in = {}, size_t chunk = 32768)
  {
    size_t pos = 0;
    do {
      const size_t end = std::min(pos + chunk, in.size());
      const int action = shim.pullFrame([&](uint8_t *dst, uint32_t max) {
        const size_t count = std::min<size_t>(end - pos, max);
        if (count) std::memcpy(dst, in.data() + pos, count);
        pos += count;
        return uint32_t(count);
      });
      assert(pos == end);
      if (!action) continue;
      assert(pos == in.size());
      if (action == 2) return {};
      assert(action == 1);
      const Bytes wire(shim.txBuf, shim.txBuf + shim.txHave);
      // A UART retry must never consume another packet or apply a second edit.
      assert(shim.pullFrame([](uint8_t *, uint32_t) -> uint32_t { std::abort(); }) == 1);
      CHECK_BYTES(Bytes(shim.txBuf, shim.txBuf + shim.txHave), wire);
      shim.consumeForwarded();
      return wire;
    } while (pos < in.size());
    return {};
  }

  void clean() const
  {
    assert(raw.empty() && !shim.rxFramer.pos && !shim.hasDrainableRx() && !shim.txPending());
  }

  void start(bool extended = true, bool filter = true)
  {
    if (filter) {
      const auto add = cmd(0x2011, keyboard);
      CHECK_BYTES(tx(add), add);
      CHECK_BYTES(rx(cc(0x2011)), cc(0x2011));
    }
    const auto c = create(extended, filter);
    CHECK_BYTES(tx(c, 1), c);
    const auto accepted = status(extended ? 0x2043 : 0x200d);
    CHECK_BYTES(rx(accepted), accepted);
  }
};

uint16_t wanted(uint16_t value) { return value > 512 ? 512 : value; }

void exchangeOrders()
{
  // Peripheral first, central first, then both crossed request orders.
  for (bool ext : {false, true}) for (bool filter : {false, true})
    for (uint8_t sub : {1, 10, 0x29}) for (uint8_t type : {0, 1, 2, 3})
      for (unsigned order = 0; order < 4; ++order) {
        if (sub == 1 && type > 1) continue;
        Replay r;
        r.start(ext, filter);
        const Bytes up = connected(link, changed(keyboard, 0, type), sub);
        const auto ask = mtu(true, 2, 517), reply = mtu(true, 3, 517);
        const auto hostAsk = mtu(false, 2, 527), hostReply = mtu(false, 3, 527);
        const auto expectedAsk = mtu(true, 2, wanted(517));
        const auto expectedReply = mtu(true, 3, wanted(517));
        if (order == 0) {
          // Delivery may coalesce Connection Complete with the first ATT PDU.
          CHECK_BYTES(r.rx(up + ask), up + expectedAsk);
          if (filter) {
            const auto remove = cmd(0x2012, keyboard);
            CHECK_BYTES(r.tx(remove), remove);
            CHECK_BYTES(r.rx(cc(0x2012)), cc(0x2012));
          }
          CHECK_BYTES(r.tx(hostReply), mtu(false, 3, wanted(527)));
        } else {
          CHECK_BYTES(r.rx(up), up);
          if (order == 2) CHECK_BYTES(r.rx(ask), expectedAsk);
          CHECK_BYTES(r.tx(hostAsk), mtu(false, 2, wanted(527)));
          if (order == 3) CHECK_BYTES(r.rx(ask + reply), expectedAsk + expectedReply);
          if (order != 1) CHECK_BYTES(r.tx(hostReply), mtu(false, 3, wanted(527)));
          if (order != 3) CHECK_BYTES(r.rx(reply), expectedReply);
        }
        r.clean();
      }
}

void boundaries()
{
  for (size_t step = 1; step <= 12; ++step) for (size_t space = 1; space <= 12; ++space) {
    Replay r;
    r.step = step;
    r.space = space;
    CHECK_BYTES(r.rx(connected()), connected());
    for (uint8_t op : {2, 3}) for (uint16_t size : {23, 185, 255, 256, 511, 512, 513, 517, 527, 768, 65535}) {
      const auto p = mtu(true, op, size);
      // First stream normally (the low octet can arrive in isolation even
      // when the peer's value is below 512). Then retry with a full TTY.
      CHECK_BYTES(r.rx(p), mtu(true, op, wanted(size)));
      r.space = 0;
      assert(r.rx(p).empty());
      r.space = space;
      CHECK_BYTES(r.rx(), mtu(true, op, wanted(size)));
      const auto t = mtu(false, op, size);
      // The upstream LE PB=2 -> PB=0 normalization still applies.
      CHECK_BYTES(r.tx(changed(t, 2, uint8_t(t[2] | 0x20)), step), mtu(false, op, wanted(size)));
      r.clean();
    }
  }
  // Every split and cap separately, including a low MTU byte buffered while
  // receiving the high byte on a later poll. No new connection may be inferred
  // from trial bytes that the TTY did not accept.
  const Bytes up = connected(), in = mtu(true, 2, 517), out = mtu(false, 3, 527);
  for (size_t cut = 1; cut < in.size(); ++cut) {
    Replay r;
    r.space = 0;
    assert(r.rx(up).empty());
    CHECK_BYTES(r.tx(out), out);
    r.space = 1;
    CHECK_BYTES(r.rx(), up);
    const auto first = r.rx(Bytes(in.begin(), in.begin() + cut));
    const auto last = r.rx(Bytes(in.begin() + cut, in.end()));
    CHECK_BYTES(first + last, mtu(true, 2, wanted(517)));
    assert(r.tx(Bytes(out.begin(), out.begin() + cut)).empty());
    CHECK_BYTES(r.tx(Bytes(out.begin() + cut, out.end())), mtu(false, 3, wanted(527)));
    r.clean();
  }
}

void unrecognized(Replay &r, uint16_t h = link)
{
  for (uint8_t op : {2, 3}) {
    const auto peer = mtu(true, op, 517, h), host = mtu(false, op, 527, h);
    CHECK_BYTES(r.rx(peer), peer);
    CHECK_BYTES(r.tx(host, 1), host);
  }
  r.clean();
}

void magneticHandoff()
{
  const auto ask = mtu(true, 2, 517), capped = mtu(true, 2, wanted(517));
  const auto up = connected();
  Replay r(false);
  const auto first = adv() + up;
  // On a cold boot the full name cannot identify a link. A later physical
  // attachment is effective on the next connection, never midway through one.
  CHECK_BYTES(r.rx(first), first);
  assert(r.cover.match(keyboard.data() + 1) == -1);
  assert(r.feed(pogo(identity(keyboard))) == 1);
  assert(r.cover.match(keyboard.data() + 1) == 1);
  unrecognized(r);
  CHECK_BYTES(r.rx(disconnected()), disconnected());
  r.start();
  CHECK_BYTES(r.rx(up + ask), up + capped);
  CHECK_BYTES(r.tx(mtu(false, 3, 527)), mtu(false, 3, wanted(527)));
  CHECK_BYTES(r.rx(disconnected()), disconnected());

  // No further UART traffic during separation. Reopening the H4 session
  // clears its handle, while the keyboard service retains its last identity.
  r.shim.resetController();
  CHECK_BYTES(r.rx(up + ask), up + capped);
  CHECK_BYTES(r.rx(disconnected()), disconnected());
  auto reverse = keyboard;
  std::reverse(reverse.begin() + 1, reverse.end());
  assert(r.cover.match(reverse.data() + 1) == -2);
  const auto wrong = connected(link, reverse);
  CHECK_BYTES(r.rx(wrong), wrong);
  unrecognized(r);
  CHECK_BYTES(r.rx(disconnected()), disconnected());

  // Swap covers without recompiling. Both share the same advertised name.
  // The new keyboard binds even if its first valid frame is a heartbeat.
  assert(r.feed(pogo(identity(other, 2, true))) == 1);
  assert(r.cover.match(keyboard.data() + 1) == 0 && r.cover.match(other.data() + 1) == 1);
  const auto both = adv(false) + up + adv(true, other) + connected(second, other);
  CHECK_BYTES(r.rx(both), both);
  const auto ask2 = mtu(true, 2, 517, second);
  CHECK_BYTES(r.rx(ask + ask2 + ask), ask + mtu(true, 2, wanted(517), second) + ask);
  unrecognized(r);
  CHECK_BYTES(r.tx(mtu(false, 3, 527, second)), mtu(false, 3, wanted(527), second));
  CHECK_BYTES(r.rx(disconnected(second) + disconnected()), disconnected(second) + disconnected());
  assert(r.feed(pogo(identity(keyboard))) == 1);
  CHECK_BYTES(r.rx(up + ask), up + capped);
  r.clean();

  const auto &c = r.shim.cover;
  assert(c.links == 7 && c.matches == 4 && c.noPeer == 1 &&
         c.reversed == 1 && c.different == 1 && c.noService == 0);
  Replay missing;
  missing.shim.cover.select = nullptr;
  CHECK_BYTES(missing.rx(up), up);
  unrecognized(missing);
  assert(missing.shim.cover.noService == 1 && missing.shim.cover.matches == 0);
}

void magneticFrames()
{
  for (bool heartbeat : {false, true}) {
    const auto full = identity(keyboard, 2, heartbeat);
    const size_t minimum = heartbeat ? 10 : 9;
    const auto wire = pogo(full);
    Replay r(false);
    // CRC and tail errors are rejected before the identity observer runs.
    assert(r.feed(changed(wire, wire.size() - 6, uint8_t(wire[wire.size() - 6] ^ 1))) == 0);
    assert(r.feed(changed(wire, wire.size() - 5, 0)) == 0);
    assert(r.parser.crcErrors == 1 && r.parser.badTail == 1);
    for (const auto &invalid : {pogo(full, 0x2f, erhaiwire::host, erhaiwire::cover),
                                 pogo(full, 0x2f, 0xa3), pogo(full, 0x2f, erhaiwire::cover, 0xa3),
                                 pogo(full, 3), pogo(changed(full, 0, 7)), pogo(changed(full, 1, 3))}) {
      assert(r.feed(invalid) == 1);
      assert(r.cover.match(keyboard.data() + 1) == -1);
    }
    for (size_t n = 0; n < minimum; ++n) {
      assert(r.feed(pogo(Bytes(full.begin(), full.begin() + n))) == 1);
      assert(r.cover.match(keyboard.data() + 1) == -1);
    }
    CHECK_BYTES(r.rx(connected()), connected());
    unrecognized(r);
    assert(r.feed(pogo(Bytes(full.begin(), full.begin() + minimum))) == 1);
    assert(r.cover.match(keyboard.data() + 1) == 1);
    // Neither damaged traffic nor host echo may replace a good identity.
    const auto impostor = identity(other, 2, heartbeat);
    assert(r.feed(changed(pogo(impostor), 8, 0xf2)) == 0);
    assert(r.feed(pogo(impostor, 0x2f, erhaiwire::host, erhaiwire::cover)) == 1);
    assert(r.cover.match(keyboard.data() + 1) == 1);

    // An actual different model or an unusable peer clears an earlier match.
    const auto zero = changed(Bytes(7, 0), 0, 1), ones = changed(Bytes(7, 0xff), 0, 1);
    for (const auto &invalid : {identity(keyboard, 1, heartbeat), identity(keyboard, 3, heartbeat),
                                 identity(keyboard, 0, heartbeat), identity(keyboard, 0xff, heartbeat),
                                 identity(zero, 2, heartbeat), identity(ones, 2, heartbeat)}) {
      Replay s;
      assert(s.cover.match(keyboard.data() + 1) == 1);
      assert(s.feed(pogo(invalid)) == 1);
      assert(s.cover.match(keyboard.data() + 1) == -1);
      const auto links = connected() + connected(second, zero) + connected(3, ones);
      CHECK_BYTES(s.rx(links), links);
      for (uint16_t h : {link, second, uint16_t(3)}) unrecognized(s, h);
    }
  }
}

void identityAndTeardown()
{
  for (const Bytes &up : {Bytes{}, connected(link, other), changed(connected(), 4, 1),
                          changed(connected(), 7, 1), changed(connected(), 8, 0xff),
                          connected(link, changed(keyboard, 0, 2), 1),
                          connected(link, changed(keyboard, 0, 3), 1),
                          connected(link, changed(keyboard, 0, 4), 10),
                          connected(link, changed(keyboard, 0, 4), 0x29),
                          changed(connected(), 3, 1)}) {
    Replay r;
    // A full name and filter-list commands alone are insufficient evidence.
    CHECK_BYTES(r.rx(adv()), adv());
    r.start();
    CHECK_BYTES(r.rx(up), up);
    unrecognized(r);
  }
  for (size_t i = 1; i < keyboard.size(); ++i) {
    Replay r;
    auto peer = changed(keyboard, i, uint8_t(keyboard[i] ^ 1));
    const auto up = connected(link, peer);
    CHECK_BYTES(r.rx(up), up);
    unrecognized(r);
  }
  // Low handles as on two consecutive reconnects, and the legal boundaries.
  for (uint16_t h : {0, 2, 3, 0x0eff}) {
    Replay s;
    const auto event = connected(h);
    CHECK_BYTES(s.rx(event + mtu(true, 2, 517, h)), event + mtu(true, 2, wanted(517), h));
    CHECK_BYTES(s.tx(mtu(false, 3, 527, h)), mtu(false, 3, wanted(527), h));
    CHECK_BYTES(s.rx(disconnected(h)), disconnected(h));
    unrecognized(s, h);
  }
  Replay r;
  const auto up = connected() + connected(second, other);
  CHECK_BYTES(r.rx(up), up);
  unrecognized(r, second);
  const auto ask = mtu(true, 2, 517);
  CHECK_BYTES(r.rx(disconnected(second) + ask), disconnected(second) + mtu(true, 2, wanted(517)));
  const auto reuse = disconnected() + connected(link, other) + ask;
  CHECK_BYTES(r.rx(reuse), reuse);
  unrecognized(r);
  for (int close = 0; close < 5; ++close) {
    Replay s;
    CHECK_BYTES(s.rx(connected()), connected());
    CHECK_BYTES(s.tx(mtu(false, 2, 527)), mtu(false, 2, wanted(527)));
    if (close == 0) s.shim.resetController();
    if (close == 1) s.shim.resetSession();
    if (close == 2) CHECK_BYTES(s.tx(cmd(0x0c03, {})), cmd(0x0c03, {}));
    if (close == 3) CHECK_BYTES(s.rx(disconnected()), disconnected());
    if (close == 4) CHECK_BYTES(s.rx(connected(link, other)), connected(link, other));
    unrecognized(s);
  }
}

void interrupted()
{
  // The H4 controller stream survives TTY close. Finishing an old link event
  // in a new session must never bind the old address to the new session.
  for (uint8_t sub : {1, 10, 0x29}) {
    const auto up = connected(link, keyboard, sub);
    for (size_t cut = 1; cut < up.size(); ++cut) {
      Replay r;
      const auto first = r.rx(Bytes(up.begin(), up.begin() + cut));
      r.shim.resetSession();
      const auto rest = r.rx(Bytes(up.begin() + cut, up.end()));
      CHECK_BYTES(first + rest, up);
      unrecognized(r);
    }
  }
  const auto in = mtu(true, 2, 517), out = mtu(false, 3, 527);
  for (size_t cut = 1; cut < in.size(); ++cut) {
    Replay r;
    CHECK_BYTES(r.rx(connected()), connected());
    assert(r.tx(Bytes(out.begin(), out.begin() + cut)).empty());
    const auto first = r.rx(Bytes(in.begin(), in.begin() + cut));
    r.shim.resetSession();
    const auto rest = r.rx(Bytes(in.begin() + cut, in.end()));
    CHECK_BYTES(first + rest, in);
    unrecognized(r);  // TX prefixes from a previous TTY session were discarded.

    // Neither direction of handle reuse may cause a split write to inherit
    // an identity. Include an ABA cycle back to the original keyboard.
    for (unsigned from = 0; from < 3; ++from) {
      Replay swapped;
      const auto before = connected(link, from == 0 ? other : keyboard);
      CHECK_BYTES(swapped.rx(before), before);
      assert(swapped.tx(Bytes(out.begin(), out.begin() + cut)).empty());
      const auto after = disconnected() + connected(link, from == 1 ? other : keyboard);
      CHECK_BYTES(swapped.rx(after), after);
      CHECK_BYTES(swapped.tx(Bytes(out.begin() + cut, out.end())), out);
      CHECK_BYTES(swapped.tx(out), from == 1 ? out : mtu(false, 3, wanted(527)));
      swapped.clean();
    }
  }
  for (const auto &end : {Bytes{4, 0x10, 1, 1}, cc(0x0c03), Bytes{4, 3, 3, 0, 4, 2},
                           Bytes{4, 0x2c, 3, 0, 4, 2}, Bytes{2, 4, 0x22, 0xff, 0xff},
                           Bytes{5, 4, 2, 0xff, 0x3f}}) {
    Replay r;
    CHECK_BYTES(r.rx(connected()), connected());
    // The immediately following request is already part of this UART read.
    CHECK_BYTES(r.rx(end + in), end + in);
    unrecognized(r);
  }
}

void commitCounters()
{
  Replay r;
  const auto &c = r.shim.cover;
  const auto up = connected() + connected(second, other);
  const auto a = mtu(true, 2, 517), b = mtu(true, 3, 517);
  r.space = 0;
  assert(r.rx(up + a + b).empty());
  assert(c.links == 0 && c.matches == 0 && c.seen == 0 && c.rxReq == 0 && c.rxRsp == 0);
  r.space = 1;
  CHECK_BYTES(r.rx(), up + mtu(true, 2, 512) + mtu(true, 3, 512));
  assert(c.links == 2 && c.matches == 1 && c.seen == 2 && c.rxReq == 1 && c.rxRsp == 1);
  CHECK_BYTES(r.tx(mtu(false, 2, 527), 1), mtu(false, 2, 512));
  CHECK_BYTES(r.tx(mtu(false, 3, 527), 1), mtu(false, 3, 512));
  assert(c.seen == 4 && c.txReq == 1 && c.txRsp == 1);
  CHECK_BYTES(r.rx(mtu(true, 2, 512)), mtu(true, 2, 512));
  CHECK_BYTES(r.tx(mtu(false, 3, 185)), mtu(false, 3, 185));
  unrecognized(r, second);
  assert(c.rxReq == 1 && c.rxRsp == 1 && c.txReq == 1 && c.txRsp == 1);
}

void nonMtuPayloads()
{
  Replay r;
  CHECK_BYTES(r.rx(connected()), connected());
  // ATT exchange lookalikes, other CIDs, malformed lengths, continuation PB,
  // complete unrelated ATT payloads and HCI ACL fragments are all transparent.
  for (bool rx : {false, true}) {
    const auto p = mtu(rx, 2, 527);
    const uint16_t first = uint16_t(link | (rx ? 0x2000 : 0));
    auto untouched = [&](const Bytes &b) { CHECK_BYTES(rx ? r.rx(b) : r.tx(b), b); };
    for (const auto &b : {changed(p, 5, 2), changed(p, 6, 1), changed(p, 7, 5), changed(p, 8, 1),
                          changed(p, 9, 0x1b), changed(p, 2, 0x12), acl(first, Bytes(24, 0x55)),
                          acl(first, {3, 0, 4, 0, 2, 0x0f, 2, 0})}) untouched(b);
    untouched(changed(p, 2, 0x32));  // Reserved PB.
    untouched(changed(p, 2, rx ? 0x62 : 0x42));  // Broadcast flags.
    if (rx) untouched(changed(p, 2, 0x02));  // Not a controller start.
    for (size_t cut = 6; cut < p.size(); ++cut) {
      untouched(acl(first, Bytes(p.begin() + 5, p.begin() + cut)));
      untouched(acl(uint16_t(link | 0x1000), Bytes(p.begin() + cut, p.end())));
    }
  }
  // Payload-shaped bytes in the middle of a longer packet are not an ATT header.
  const Bytes tail = mtu(true, 3, 517, second);
  const Bytes large = acl(uint16_t(0x2000 | link), Bytes(523, 0x55) + mtu(true, 2, 517));
  CHECK_BYTES(r.rx(large + mtu(true, 2, 517) + tail), large + mtu(true, 2, wanted(517)) + tail);
  r.clean();
}

void heldEvents()
{
  // v0.11.0 handles SRS scan and advertising-set transactions before the
  // normal RX loop. Both can consume prefixes of unrelated HCI events. The
  // synthetic command completions must not change the following ACL's offsets.
  const Bytes scan = cmd(0xfdd0, {4, 1, 1, 1, 0, 1, 0, 0xe0, 1, 0x30, 0});
  const Bytes scanStart = cmd(0x2041, {0, 0, 1, 0, 0xe0, 1, 0x30, 0});
  const Bytes scanEnable = cmd(0x2042, {1, 1, 0, 0, 0, 0});
  const Bytes translated = {4, 0x0e, 6, 1, 0xd0, 0xfd, 0, 4, 1};
  {
    Replay r;
    CHECK_BYTES(r.tx(scan), scanStart);
    const auto up = connected();
    assert(r.rx(Bytes{4}).empty());  // The prefix lives in scanHold, not rxFramer.
    r.shim.resetSession();
    CHECK_BYTES(r.rx(Bytes(up.begin() + 1, up.end())), Bytes(up.begin() + 1, up.end()));
    unrecognized(r);
  }
  const Bytes random = cmd(0x2035, {2, 0x21, 0x22, 0x23, 0x24, 0x25, 0xc1});
  const Bytes set = cmd(0x207f, changed(changed(Bytes(27), 0, 2), 10, 1));
  const Bytes setReply = {4, 0x0e, 5, 1, 0x7f, 0x20, 0, 4};
  const Bytes ask = mtu(true, 2, 517), capped = mtu(true, 2, wanted(517));
  const Bytes tail = mtu(true, 2, 517, second);
  const Bytes middle = status(0x2043) + adv(false, other) + completed;
  for (size_t step : {1, 7, 255, 32768}) for (size_t cap : {1, 3, 256, 32768}) {
    Replay r;
    r.step = step;
    r.space = cap;
    CHECK_BYTES(r.tx(scan, 1), scanStart);
    const Bytes prefix = middle + connected();
    CHECK_BYTES(r.rx(prefix + ask + cc(0x2041) + tail), prefix + capped + tail);
    CHECK_BYTES(r.tx(), scanEnable);
    CHECK_BYTES(r.rx(ask + cc(0x2042) + ask + tail), capped + translated + capped + tail);
    r.clean();
    CHECK_BYTES(r.tx(random), Bytes{});
    CHECK_BYTES(r.rx(), cc(0x2035));
    CHECK_BYTES(r.tx(set), set);
    const auto reconnect = disconnected() + middle + connected();
    CHECK_BYTES(r.rx(reconnect + ask + setReply + tail), reconnect + capped + tail);
    CHECK_BYTES(r.tx(), random);
    CHECK_BYTES(r.rx(cc(0x2035) + ask + tail), setReply + capped + tail);
    assert(r.shim.scanTranslated == 1 && r.shim.advRandReplayed == 1);
    r.clean();

    // Split an ATT PDU across two ACL frames. The interleaved Command Status
    // takes the held path, with a synthetic response replacing it on scan.
    for (bool scanning : {false, true}) {
      Replay s;
      s.step = step;
      s.space = cap;
      CHECK_BYTES(s.rx(connected()), connected());
      if (scanning) CHECK_BYTES(s.tx(scan), scanStart);
      else CHECK_BYTES(s.tx(set), changed(set, 14, 0));  // No random address was configured.
      const Bytes start = acl(uint16_t(0x2000 | link), {3, 0, 4, 0, 3, 5});
      const Bytes end = acl(uint16_t(0x1000 | link), {2});
      const auto cs = status(scanning ? 0x2041 : 0x207f, 0x0c);
      const auto delivered = scanning ? changed(translated, 6, 0x0c) : cs;
      CHECK_BYTES(s.rx(start + cs + end + tail + ask), start + delivered + end + tail + capped);
      s.clean();
    }
  }
}

void crowded()
{
  Replay r;
  r.space = 3;
  r.step = 67;
  const auto up = connected();
  CHECK_BYTES(r.rx(up), up);
  Bytes in, expected;
  for (unsigned i = 0; i < 256; ++i) {
    auto ev = adv(i % 2 == 0, other);
    if (i % 4 == 0) ev[5] |= 0x20;
    if (i % 4 == 1) ev[4] = 2;
    const auto pad = acl(uint16_t(0x2000 | second), Bytes(i % 31, 0x34));
    const auto traffic = ev + completed + pad + mtu(true, 3, 517, second);
    const auto a = traffic + mtu(true, 2, 517);
    const auto b = traffic + mtu(true, 2, wanted(517));
    in.insert(in.end(), a.begin(), a.end());
    expected.insert(expected.end(), b.begin(), b.end());
  }
  assert(in.size() < 32768 && in.size() > 16384);
  CHECK_BYTES(r.rx(in), expected);
  r.clean();
}
} // namespace

int main()
{
  magneticHandoff();
  magneticFrames();
  exchangeOrders();
  boundaries();
  identityAndTeardown();
  interrupted();
  commitCounters();
  nonMtuPayloads();
  heldEvents();
  crowded();
  std::puts("h4_cover_mtu PASS: Pogo handoff, ATT exchange, reconnects and short writes");
}
