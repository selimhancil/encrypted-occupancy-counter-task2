// Minimal stand-in for mbed.h, ONLY to compile-check mbed/main.cpp on a PC.
// It does nothing. Real builds use the real Mbed library.
#ifndef MBED_STUB_H
#define MBED_STUB_H
#include <stdint.h>
#include <stdio.h>
#include <string.h>
enum PinName { p5 = 5, p6, p7, p8, p9, p10, p20 = 20, LED1 = 100, LED4 = 103 };
class DigitalOut {
public:
    explicit DigitalOut(PinName) : v_(0) {}
    DigitalOut& operator=(int v) { v_ = v; return *this; }
private:
    int v_;
};
class AnalogIn {
public:
    explicit AnalogIn(PinName) {}
    unsigned short read_u16() { return 0; }
};
class Timer {
public:
    void start() {}
    int read_us() { return 1000000000; }
};
inline void wait_us(int) {}
#endif
