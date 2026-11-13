// Pre-shared keys for the two boards. Both boards must use the SAME values.
// Change these for your team before the final demo.
//   K1  : shared key used in Fig. 2 and to send Kr back in Fig. 4
//   KTx : transmitter key; the receiver uses it to protect Kr
//   Kr  : receiver private key (only the receiver board needs it)
#ifndef TASK2_KEYS_CONFIG_H
#define TASK2_KEYS_CONFIG_H

#include <stdint.h>

static const uint8_t CONFIG_K1[16] = {0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
                                      0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C};
static const uint8_t CONFIG_KTX[16] = {0x60, 0x3D, 0xEB, 0x10, 0x15, 0xCA, 0x71, 0xBE,
                                       0x2B, 0x73, 0xAE, 0xF0, 0x85, 0x7D, 0x77, 0x81};
static const uint8_t CONFIG_KR[16] = {0x1F, 0x35, 0x2C, 0x07, 0x3B, 0x61, 0x08, 0xD7,
                                      0x2D, 0x98, 0x10, 0xA3, 0x09, 0x14, 0xDF, 0xF4};

// Radio address used by both boards (same as Task 1's test program).
static const unsigned long long CONFIG_RADIO_ADDRESS = 0x1F22676D90ULL;

#endif
