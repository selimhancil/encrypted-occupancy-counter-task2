// Interface that Task 4 (AE engine) must implement.
//
// Parameters follow the project handout: 128-bit key, 96-bit nonce,
// 64-bit authentication tag, associated data and plaintext < 250 bytes.
#ifndef TASK2_AE_INTERFACE_H
#define TASK2_AE_INTERFACE_H

#include <stddef.h>
#include <stdint.h>

namespace task2 {

const size_t AE_KEY_LEN = 16;    // 128-bit key
const size_t AE_NONCE_LEN = 12;  // 96-bit nonce
const size_t AE_TAG_LEN = 8;     // 64-bit tag

class AuthenticatedCipher {
public:
    virtual ~AuthenticatedCipher() {}

    // C = E_AE(plaintext, key). Writes ptLen bytes to ct and 8 bytes to tag.
    // Return false only if the arguments are invalid.
    virtual bool encrypt(const uint8_t key[AE_KEY_LEN],
                         const uint8_t nonce[AE_NONCE_LEN],
                         const uint8_t* ad, size_t adLen,
                         const uint8_t* pt, size_t ptLen,
                         uint8_t* ct, uint8_t tag[AE_TAG_LEN]) = 0;

    // plaintext = D_AE(C, key). Recomputes the tag and compares it with the
    // received tag. Return true ONLY if the tag matches. If it returns false,
    // Task 2 throws away whatever was written to pt.
    virtual bool decrypt(const uint8_t key[AE_KEY_LEN],
                         const uint8_t nonce[AE_NONCE_LEN],
                         const uint8_t* ad, size_t adLen,
                         const uint8_t* ct, size_t ctLen,
                         const uint8_t tag[AE_TAG_LEN],
                         uint8_t* pt) = 0;
};

}  // namespace task2

#endif
