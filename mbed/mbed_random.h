// Random bytes on the LPC1768 (it has no hardware random generator).
// Mixes noise from an unconnected analog pin with timer jitter.
// Good enough for a class demo; not for real security products.
#ifndef TASK2_MBED_RANDOM_H
#define TASK2_MBED_RANDOM_H

#include "mbed.h"
#include "task2/random_interface.h"

class MbedRandom : public task2::RandomSource {
public:
    // Use an analog pin that is NOT connected to anything (p15..p20).
    explicit MbedRandom(PinName floatingAnalogPin) : adc_(floatingAnalogPin), state_(0x6D2B79F5u) {
        timer_.start();
        for (int i = 0; i < 64; i++) stir();
    }

    virtual void fill(uint8_t* buf, size_t len) {
        for (size_t i = 0; i < len; i++) {
            stir();
            buf[i] = (uint8_t)(state_ >> 24);
        }
    }

private:
    void stir() {
        uint32_t noise = adc_.read_u16();
        state_ ^= noise ^ ((uint32_t)timer_.read_us() << 16);
        state_ ^= state_ << 13;  // xorshift32
        state_ ^= state_ >> 17;
        state_ ^= state_ << 5;
    }

    AnalogIn adc_;
    Timer timer_;
    uint32_t state_;
};

#endif
