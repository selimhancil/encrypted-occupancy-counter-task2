#include "task2/runner.h"

namespace task2 {

static bool waitFor(Transmitter& tx, Radio& radio, uint32_t timeoutMs,
                    Transmitter::State target) {
    // Each protocol needs at most 3 replies; allow some unrelated frames too.
    for (int i = 0; i < 16; i++) {
        uint8_t buf[MAX_FRAME_LEN];
        size_t n = radio.receive(buf, sizeof(buf), timeoutMs);
        if (n == 0) {
            tx.timeout();
            return false;
        }
        tx.handleFrame(buf, n);
        if (tx.state() == target) return true;
        if (tx.state() == Transmitter::FAILED) return false;
    }
    tx.timeout();
    return false;
}

bool runAuthentication(Transmitter& tx, Radio& radio, uint32_t timeoutMs) {
    if (!tx.startAuthentication()) return false;
    return waitFor(tx, radio, timeoutMs, Transmitter::AUTHENTICATED);
}

bool runKeyExchange(Transmitter& tx, Radio& radio, uint32_t timeoutMs) {
    if (!tx.startKeyExchange()) return false;
    return waitFor(tx, radio, timeoutMs, Transmitter::KEY_CONFIRMED);
}

HandleResult pollReceiver(Receiver& rx, Radio& radio, uint32_t timeoutMs) {
    uint8_t buf[MAX_FRAME_LEN];
    size_t n = radio.receive(buf, sizeof(buf), timeoutMs);
    if (n == 0) return RESULT_IGNORED;
    return rx.handleFrame(buf, n);
}

}  // namespace task2
