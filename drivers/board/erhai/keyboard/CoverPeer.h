// SPDX-License-Identifier: GPL-2.0-only
// Erhai board only. OnePlusOSS sm8750 cc463675855a, pogo_keyboard_core.c
// lines 525-540 (sync and heartbeat), 1600-1611 and 1946-1950 (BLE name/address).
// erhai-oplus-pogopin-kb-24924.dtsi lines 152-155 and -eu.dtsi lines 156-159:
// the second entry of keyboard-ble-name-strings is OnePlus Pad 2 Pro Keyboard.
#pragma once
#include "PogoProtocol.h"

namespace erhaiwire {
struct CoverPeer {
    // A single atomic snapshot, never exposed in the registry. Keep the last
    // attached peer through detachment and sleep, not across a cold boot.
    uint64_t identity = 0;

    static uint64_t pack(const uint8_t *p, bool reverse = false) {
        uint64_t value = 0;
        for (unsigned i = 0; i < 6; ++i)
            value |= uint64_t(p[reverse ? 5u - i : i]) << (8u * i);
        return value;
    }

    // Called only for complete frames accepted by Parser::push (tail and CRC).
    void observe(const uint8_t *f) {
        if (f[3] != 0x2f || f[1] != cover || f[2] != host || f[4] < 2) return;
        const uint8_t *d = f + 5;
        if (d[1] != 2 || (d[0] != 1 && d[0] != 5)) return;
        const unsigned brand = d[0] == 1 ? 2u : 3u;
        if (f[4] < brand + 7u) return;
        uint64_t value = d[brand] == 2 ? pack(d + brand + 1) : 0;
        if (value == 0xffffffffffffULL) value = 0;
        __atomic_store_n(&identity, value, __ATOMIC_RELEASE);
    }

    // Compare on this side of the kernel interface. Only an exact HCI wire
    // order match can opt in. Reverse order is a diagnostic, never a fallback.
    int match(const uint8_t *peer) const {
        const uint64_t value = __atomic_load_n(&identity, __ATOMIC_ACQUIRE);
        if (!value) return -1;
        if (value == pack(peer)) return 1;
        return value == pack(peer, true) ? -2 : 0;
    }
};
}  // namespace erhaiwire
