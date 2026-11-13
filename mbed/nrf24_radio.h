// Example Task 1 adapter: wraps the nRF24L01P driver as a task2::Radio.
//
// Task 1 owns this file and may change it. Task 2 only needs send() and
// receive() to behave as described in include/task2/radio_interface.h.
//
// On-air packet (fixed 32-byte nRF24L01+ payload):
//   [length][frame bytes ...][zero padding]
#ifndef TASK2_NRF24_RADIO_H
#define TASK2_NRF24_RADIO_H

#include <string.h>

#include "mbed.h"
#include "nRF24L01P.h"
#include "task2/radio_interface.h"

class Nrf24Radio : public task2::Radio {
public:
    static const int PAYLOAD = 32;

    explicit Nrf24Radio(nRF24L01P& nrf) : nrf_(nrf) {}

    // Same settings as Task 1's test program. Both boards must match.
    void begin(unsigned long long address) {
        nrf_.powerUp();
        nrf_.setRfOutputPower(-6);
        nrf_.setTxAddress(address, DEFAULT_NRF24L01P_ADDRESS_WIDTH);
        nrf_.setRxAddress(address, DEFAULT_NRF24L01P_ADDRESS_WIDTH);
        nrf_.setAirDataRate(2000);
        nrf_.setTransferSize(PAYLOAD);
        nrf_.setReceiveMode();
        nrf_.enable();
    }

    virtual bool send(const uint8_t* data, size_t len) {
        if (len == 0 || len > PAYLOAD - 1) return false;
        char pkt[PAYLOAD];
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = (char)len;
        memcpy(pkt + 1, data, len);
        return nrf_.write(NRF24L01P_PIPE_P0, pkt, PAYLOAD) == PAYLOAD;
    }

    virtual size_t receive(uint8_t* buf, size_t maxLen, uint32_t timeoutMs) {
        Timer t;
        t.start();
        while ((uint32_t)t.read_us() < timeoutMs * 1000UL) {
            if (nrf_.readable(NRF24L01P_PIPE_P0)) {
                char pkt[PAYLOAD];
                int n = nrf_.read(NRF24L01P_PIPE_P0, pkt, PAYLOAD);
                size_t len = (uint8_t)pkt[0];
                if (n != PAYLOAD || len == 0 || len > PAYLOAD - 1 || len > maxLen) continue;
                memcpy(buf, pkt + 1, len);
                return len;
            }
        }
        return 0;
    }

private:
    nRF24L01P& nrf_;
};

#endif
