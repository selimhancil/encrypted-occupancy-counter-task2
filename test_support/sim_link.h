// In-memory "radio" so the TX and RX can run in one PC program.
// Frames sent by one side wait in a queue until the test delivers them.
// A test can change or drop frames on the way (to simulate attacks).
#ifndef TASK2_SIM_LINK_H
#define TASK2_SIM_LINK_H

#include <deque>
#include <functional>
#include <random>
#include <vector>

#include "task2/radio_interface.h"
#include "task2/random_interface.h"
#include "task2/receiver.h"
#include "task2/transmitter.h"

namespace task2 {

typedef std::vector<uint8_t> Bytes;

enum Direction { TX_TO_RX, RX_TO_TX };

class SimLink {
public:
    class Endpoint : public Radio {
    public:
        Endpoint(SimLink& link, Direction outDir) : link_(link), outDir_(outDir) {}
        bool send(const uint8_t* data, size_t len) override {
            if (len == 0 || len > 31) return false;
            link_.push(outDir_, Bytes(data, data + len));
            return true;
        }
        // Never blocks. beforeReceive lets the other side run first (PC only).
        size_t receive(uint8_t* buf, size_t maxLen, uint32_t) override {
            if (beforeReceive) beforeReceive();
            std::deque<Bytes>& q = link_.queue(outDir_ == TX_TO_RX ? RX_TO_TX : TX_TO_RX);
            if (q.empty()) return 0;
            Bytes f = q.front();
            q.pop_front();
            if (f.size() > maxLen) return 0;
            for (size_t i = 0; i < f.size(); i++) buf[i] = f[i];
            return f.size();
        }
        std::function<void()> beforeReceive;

    private:
        SimLink& link_;
        Direction outDir_;
    };

    SimLink() : txRadio(*this, TX_TO_RX), rxRadio(*this, RX_TO_TX) {}

    // Called for every sent frame. Change the bytes, or return false to drop it.
    std::function<bool(Direction, Bytes&)> onSend;
    // Called for every delivered frame (for printing).
    std::function<void(Direction, const Bytes&)> onDeliver;

    std::deque<Bytes>& queue(Direction d) { return d == TX_TO_RX ? toRx_ : toTx_; }

    void push(Direction d, Bytes f) {
        if (onSend && !onSend(d, f)) return;
        queue(d).push_back(f);
    }

    // Deliver frames one by one until both queues are empty.
    void pump(Transmitter& tx, Receiver& rx) {
        for (int guard = 0; guard < 100 && (!toRx_.empty() || !toTx_.empty()); guard++) {
            if (!toRx_.empty()) {
                Bytes f = toRx_.front();
                toRx_.pop_front();
                if (onDeliver) onDeliver(TX_TO_RX, f);
                rx.handleFrame(f.data(), f.size());
            }
            if (!toTx_.empty()) {
                Bytes f = toTx_.front();
                toTx_.pop_front();
                if (onDeliver) onDeliver(RX_TO_TX, f);
                tx.handleFrame(f.data(), f.size());
            }
        }
    }

    // Remove everything that is waiting (used by attack tests).
    void clear() {
        toRx_.clear();
        toTx_.clear();
    }

    Endpoint txRadio;
    Endpoint rxRadio;

private:
    std::deque<Bytes> toRx_;
    std::deque<Bytes> toTx_;
};

// Random bytes for the PC. Seeded, so test runs repeat exactly.
class PcRandom : public RandomSource {
public:
    explicit PcRandom(uint32_t seed) : gen_(seed) {}
    void fill(uint8_t* buf, size_t len) override {
        for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(gen_() & 0xFF);
    }

private:
    std::mt19937 gen_;
};

}  // namespace task2

#endif
