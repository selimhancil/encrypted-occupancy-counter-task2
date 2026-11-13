// Interface that Task 1 (radio) must implement.
//
// Task 2 never touches the nRF24L01+ directly. It only calls send() and
// receive(). Task 1 wraps the real radio driver in a class that implements
// this interface (see mbed/nrf24_radio.h for an example adapter).
#ifndef TASK2_RADIO_INTERFACE_H
#define TASK2_RADIO_INTERFACE_H

#include <stddef.h>
#include <stdint.h>

namespace task2 {

class Radio {
public:
    virtual ~Radio() {}

    // Send one frame of 1..31 bytes. The other board must receive exactly
    // the same bytes and the same length. Return true if the frame was sent.
    virtual bool send(const uint8_t* data, size_t len) = 0;

    // Wait up to timeoutMs for one frame. Copy it into buf and return its
    // length. Return 0 if nothing arrived before the timeout.
    virtual size_t receive(uint8_t* buf, size_t maxLen, uint32_t timeoutMs) = 0;
};

}  // namespace task2

#endif
