// Stand-in for Task 4's header, ONLY for the PC compile check.
#ifndef TASK4_STUB_H
#define TASK4_STUB_H
#include "task2/ae_interface.h"
class Task4AeEngine : public task2::AuthenticatedCipher {
public:
    virtual bool encrypt(const uint8_t*, const uint8_t*, const uint8_t*, size_t, const uint8_t*,
                         size_t, uint8_t*, uint8_t*) { return false; }
    virtual bool decrypt(const uint8_t*, const uint8_t*, const uint8_t*, size_t, const uint8_t*,
                         size_t, const uint8_t*, uint8_t*) { return false; }
};
#endif
