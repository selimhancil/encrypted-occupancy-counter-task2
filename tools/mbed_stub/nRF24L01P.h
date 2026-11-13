// Stand-in for Task 1's nRF24L01P driver header, ONLY for the PC compile check.
#ifndef NRF24_STUB_H
#define NRF24_STUB_H
#include "mbed.h"
#define NRF24L01P_PIPE_P0 0
#define DEFAULT_NRF24L01P_ADDRESS_WIDTH 5
class nRF24L01P {
public:
    nRF24L01P(PinName, PinName, PinName, PinName, PinName, PinName) {}
    void powerUp() {}
    void setRfOutputPower(int) {}
    void setTxAddress(unsigned long long, int) {}
    void setRxAddress(unsigned long long, int) {}
    void setAirDataRate(int) {}
    void setTransferSize(int) {}
    void setReceiveMode() {}
    void enable() {}
    int write(int, char*, int n) { return n; }
    int read(int, char*, int n) { return n; }
    bool readable(int) { return false; }
};
#endif
