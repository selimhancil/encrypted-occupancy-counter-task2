// FAKE AE for tests. NOT SECURE. See fake_ae.h.
#include "fake_ae.h"

#include "task2/protocol.h"

namespace task2 {

static uint64_t mix(uint64_t x) {  // splitmix64 finalizer
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static uint64_t absorb(uint64_t h, const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; i++) h = mix(h ^ p[i]);
    return mix(h ^ n);
}

static uint64_t seed(const uint8_t* key, const uint8_t* nonce) {
    uint64_t h = absorb(0x46414B45ULL, key, AE_KEY_LEN);  // "FAKE"
    return absorb(h, nonce, AE_NONCE_LEN);
}

static void keystream(uint64_t s, const uint8_t* in, size_t n, uint8_t* out) {
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(in[i] ^ (mix(s + 1 + i) & 0xFF));
}

static uint64_t computeTag(uint64_t s, const uint8_t* ad, size_t adLen, const uint8_t* ct,
                           size_t ctLen) {
    uint64_t h = absorb(mix(s ^ 0xA5), ad, adLen);
    return absorb(h, ct, ctLen);
}

bool FakeAuthenticatedCipher::encrypt(const uint8_t key[AE_KEY_LEN],
                                      const uint8_t nonce[AE_NONCE_LEN], const uint8_t* ad,
                                      size_t adLen, const uint8_t* pt, size_t ptLen,
                                      uint8_t* ct, uint8_t tag[AE_TAG_LEN]) {
    if (adLen >= 250 || ptLen >= 250) return false;
    uint64_t s = seed(key, nonce);
    keystream(s, pt, ptLen, ct);
    uint64_t t = computeTag(s, ad, adLen, ct, ptLen);
    for (size_t i = 0; i < AE_TAG_LEN; i++) tag[i] = (uint8_t)(t >> (8 * i));
    return true;
}

bool FakeAuthenticatedCipher::decrypt(const uint8_t key[AE_KEY_LEN],
                                      const uint8_t nonce[AE_NONCE_LEN], const uint8_t* ad,
                                      size_t adLen, const uint8_t* ct, size_t ctLen,
                                      const uint8_t tag[AE_TAG_LEN], uint8_t* pt) {
    if (adLen >= 250 || ctLen >= 250) return false;
    uint64_t s = seed(key, nonce);
    uint64_t t = computeTag(s, ad, adLen, ct, ctLen);
    uint8_t expected[AE_TAG_LEN];
    for (size_t i = 0; i < AE_TAG_LEN; i++) expected[i] = (uint8_t)(t >> (8 * i));
    if (!constantTimeEqual(expected, tag, AE_TAG_LEN)) return false;
    keystream(s, ct, ctLen, pt);
    return true;
}

}  // namespace task2
