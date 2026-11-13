// FAKE authenticated encryption, ONLY for PC tests and the PC demo.
//
// !!! NOT SECURE. DO NOT USE ON THE REAL SYSTEM. !!!
// It only behaves like an AE engine: a changed tag, ciphertext, nonce,
// associated data or a wrong key makes decrypt() return false.
// The real engine comes from Task 4 and implements the same interface.
#ifndef TASK2_FAKE_AE_H
#define TASK2_FAKE_AE_H

#include "task2/ae_interface.h"

namespace task2 {

class FakeAuthenticatedCipher : public AuthenticatedCipher {
public:
    virtual bool encrypt(const uint8_t key[AE_KEY_LEN], const uint8_t nonce[AE_NONCE_LEN],
                         const uint8_t* ad, size_t adLen, const uint8_t* pt, size_t ptLen,
                         uint8_t* ct, uint8_t tag[AE_TAG_LEN]);
    virtual bool decrypt(const uint8_t key[AE_KEY_LEN], const uint8_t nonce[AE_NONCE_LEN],
                         const uint8_t* ad, size_t adLen, const uint8_t* ct, size_t ctLen,
                         const uint8_t tag[AE_TAG_LEN], uint8_t* pt);
};

}  // namespace task2

#endif
