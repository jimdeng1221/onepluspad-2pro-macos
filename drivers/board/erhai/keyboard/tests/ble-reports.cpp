// SPDX-License-Identifier: GPL-2.0-only
#include "../BleReports.h"
#include <cassert>
#include <cstdio>
#include <cstring>

namespace {
using namespace erhaible;

// Walk the KA030 map's HID short items independently of the callback's length table.
void framing(const uint8_t *map, unsigned length) {
    unsigned input[256]{}, output[256]{}, id = 0, size = 0, count = 0;
    for (unsigned i = 0; i < length;) {
        const unsigned tag = map[i++];
        const unsigned n = (tag & 3) == 3 ? 4 : tag & 3;
        assert(tag != 0xfe && i + n <= length);
        switch (tag) {
            case 0x85: id = map[i]; break;
            case 0x75: size = map[i]; break;
            case 0x95: count = map[i]; break;
            case 0x81: input[id] += size * count; break;
            case 0x91: output[id] += size * count; break;
        }
        i += n;
    }
    assert(input[1] == 64 && input[2] == 16 && input[3] == 232);
    for (unsigned i = 0; i < 256; ++i) {
        assert(output[i] == (i == 1 ? 8u : 0u)); // Keyboard LEDs only.
        if (i < 1 || i > 3) assert(!input[i]);
        assert(reportSize(i) == (input[i] ? 1 + input[i] / 8 : 0));
    }
}

void descriptor() {
    // Captured 22d9:3869 map, VersionNumber 768. Offsets include both key collections.
    static_assert(mapSize == 567 && sizeof(keys) == 111 && sizeof(touch) == 8);
    static_assert(sizeof(finger) == 78 && sizeof(tail) == 58);
    uint8_t map[567];
    std::memcpy(map, keys, sizeof(keys));
    std::memcpy(map + 111, touch, sizeof(touch));
    for (unsigned i = 0; i < 5; ++i) std::memcpy(map + 119 + 78*i, finger, sizeof(finger));
    std::memcpy(map + 509, tail, sizeof(tail));
    // The host runner checks this against the digest from the physical cover.
    for (uint8_t byte : map) std::printf("%02x", unsigned(byte));
    std::putchar('\n');
    assert(map[7] == 1 && map[66] == 0xc0 && map[74] == 2 && map[110] == 0xc0);
    assert(map[112] == 0x0d && map[114] == 5 && map[118] == 3 && map[566] == 0xc0);
    framing(map, sizeof(map));
    assert(matches(map, sizeof(map)) && !matches(nullptr, sizeof(map)));
    for (unsigned n = 0; n <= sizeof(map) + 1; ++n)
        if (n != sizeof(map)) assert(!matches(map, n)); // Includes the truncated 516-byte map.
    for (auto &byte : map) {
        byte ^= 1;
        assert(!matches(map, sizeof(map)));
        byte ^= 1;
    }
    map[3] = 2; // Generic Desktop Mouse in place of Keyboard.
    assert(!matches(map, sizeof(map)));
}

// Keep the last byte significant in all three report types.
Report frame(unsigned index) {
    if (index % 3 == 0) return {{1, 2, 0, 4, 5, 6, 7, 8, uint8_t(9 + index)}};
    if (index % 3 == 1) return {{2, uint8_t(index), 1}};
    Report pad{{3}};
    pad.bytes[26] = uint8_t(index);
    pad.bytes[29] = 2;
    return pad;
}

void expect(Inbox &q, unsigned index) {
    Report actual;
    assert(!q.release && q.pop(actual));
    const Report wanted = frame(index);
    assert(!std::memcmp(actual.bytes, wanted.bytes, sizeof(wanted.bytes)));
}

void empty(Inbox &q) {
    Report r;
    assert(!q.count && !q.pop(r));
    for (const auto &slot : q.pending)
        for (auto byte : slot.bytes) assert(!byte); // No stale keystrokes.
}

void ordering() {
    Inbox q[2]{};
    for (auto &in:q) { in.select(true); in.release=false; }
    Report down=frame(0), click=frame(2), up=frame(3), r{};
    down.sequence=1; click.sequence=2; up.sequence=3;
    down.received=click.received=up.received=100;
    q[0].push(down); q[1].push(click); q[0].push(up);
    for (unsigned i=1; i<=3; ++i)
        assert(nextReport(q,true,true,r) && r.sequence==i);
    assert(!nextReport(q,true,true,r));
    q[1].push(click); q[0].push(up);
    assert(nextReport(q,true,false,r) && r.sequence==3);
    assert(!nextReport(q,true,false,r));
    q[1].expire(599);
    assert(q[1].count && !q[1].release);
    q[1].expire(600);
    assert(q[1].release && !q[0].release && !nextReport(q,true,true,r));
    empty(q[0]); empty(q[1]);
}

void queue() {
    Inbox q{};
    q.push(frame(0));
    empty(q);
    q.select(true);
    assert(q.release);
    q.release = false;

    // Drain part of a full queue, then refill past the end of the ring.
    constexpr unsigned capacity = Inbox::capacity;
    constexpr unsigned partial = capacity / 2;
    for (unsigned i = 0; i < capacity; ++i) q.push(frame(i));
    q.select(true);
    for (unsigned i = 0; i < partial; ++i) expect(q, i);
    for (unsigned i = capacity; i < capacity + partial; ++i) q.push(frame(i));
    for (unsigned i = partial; i < capacity + partial; ++i) expect(q, i);
    empty(q);

    // Overflow with a nonzero head. The worker must see release before new input.
    for (unsigned i = 0; i < capacity; ++i) q.push(frame(i));
    assert(!q.release && q.count == capacity);
    q.push(frame(capacity));
    q.push(frame(capacity + 1));
    assert(q.release && q.count == 2);
    q.release = false;
    expect(q, capacity);
    expect(q, capacity + 1);
    empty(q);

    // A malformed input requests release even if the prior press was already read.
    q.push(frame(0));
    expect(q, 0);
    q.clear();
    assert(q.release && q.enabled);
    empty(q);
    q.release = false;

    q.push(frame(0));
    q.push(frame(1));
    q.select(false); // Wired takes priority even if BLE callbacks continue.
    assert(q.release);
    q.release = false;
    q.select(false);
    q.push(frame(2));
    assert(!q.release);
    empty(q);
    q.select(true);
    q.push(frame(3));
    assert(q.release);
    q.release = false;
    expect(q, 3);
    empty(q);
}
}

int main() {
    descriptor();
    queue();
    ordering();
}
