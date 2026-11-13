#include "task2/protocol.h"

#include <string.h>

namespace task2 {

const char* errorName(ErrorCode e) {
    switch (e) {
        case ERR_NONE: return "none";
        case ERR_WRONG_ORDER: return "wrong message order";
        case ERR_WRONG_AUTH_CODE: return "wrong authorization code";
        case ERR_MALFORMED: return "malformed frame";
        case ERR_BAD_TAG: return "authentication tag check failed";
        case ERR_WRONG_CHALLENGE: return "challenge does not match";
        case ERR_KEY_MISMATCH: return "returned Kr does not match";
        case ERR_BAD_ACK: return "ACK does not match";
        case ERR_NOT_AUTHENTICATED: return "not authenticated yet";
        case ERR_PEER_NACK: return "other board sent NACK";
        case ERR_RADIO: return "radio error or timeout";
        case ERR_CRYPTO: return "AE engine error";
    }
    return "unknown";
}

const char* frameName(uint8_t type) {
    switch (type) {
        case FRAME_AUTH_CODE: return "AUTH_CODE";
        case FRAME_CHALLENGE: return "CHALLENGE";
        case FRAME_CHALLENGE_RESPONSE: return "CHALLENGE_RESPONSE";
        case FRAME_KEY_OFFER: return "KEY_OFFER";
        case FRAME_KEY_RETURN: return "KEY_RETURN";
        case FRAME_ACK: return "ACK";
        case FRAME_NACK: return "NACK";
    }
    return "OTHER";
}

bool isTask2Frame(const uint8_t* frame, size_t len) {
    if (frame == NULL || len == 0) return false;
    uint8_t t = frame[0];
    if (t < FRAME_AUTH_CODE || t > FRAME_NACK) return false;
    if (t == FRAME_AUTH_CODE && len == 3) {
        uint16_t code = (uint16_t)((frame[1] << 8) | frame[2]);
        if (code == AUTH_CODE_DATA_EXCHANGE) return false;  // Fig. 3 owns this
    }
    return true;
}

size_t buildAuthCodeFrame(uint8_t* out, uint16_t code) {
    out[0] = FRAME_AUTH_CODE;
    out[1] = (uint8_t)(code >> 8);
    out[2] = (uint8_t)(code & 0xFF);
    return 3;
}

bool parseAuthCodeFrame(const uint8_t* frame, size_t len, uint16_t* code) {
    if (frame == NULL || len != 3 || frame[0] != FRAME_AUTH_CODE) return false;
    *code = (uint16_t)((frame[1] << 8) | frame[2]);
    return true;
}

size_t buildNackFrame(uint8_t* out, ErrorCode reason) {
    out[0] = FRAME_NACK;
    out[1] = (uint8_t)reason;
    return 2;
}

// nonce (12 bytes) = [type][code hi][code lo]['T']['2'][0][0][0][nonceField 4]
// The frame type is inside the nonce, so the TX and RX never use the same
// nonce for different messages even when the random part repeats.
static void makeNonce(uint8_t nonce[AE_NONCE_LEN], uint8_t type, uint16_t code,
                      const uint8_t nonceField[NONCE_FIELD_LEN]) {
    memset(nonce, 0, AE_NONCE_LEN);
    nonce[0] = type;
    nonce[1] = (uint8_t)(code >> 8);
    nonce[2] = (uint8_t)(code & 0xFF);
    nonce[3] = 'T';
    nonce[4] = '2';
    memcpy(nonce + 8, nonceField, NONCE_FIELD_LEN);
}

// associated data = [type][code hi][code lo] + optional 8-byte session challenge
static size_t makeAd(uint8_t* ad, uint8_t type, uint16_t code, const uint8_t* binding) {
    ad[0] = type;
    ad[1] = (uint8_t)(code >> 8);
    ad[2] = (uint8_t)(code & 0xFF);
    if (binding == NULL) return 3;
    memcpy(ad + 3, binding, CHALLENGE_LEN);
    return 3 + CHALLENGE_LEN;
}

size_t sealFrame(AuthenticatedCipher& ae, const uint8_t key[KEY_LEN],
                 uint8_t type, uint16_t code, const uint8_t* sessionBinding,
                 const uint8_t nonceField[NONCE_FIELD_LEN],
                 const uint8_t* pt, size_t ptLen, uint8_t* out) {
    size_t total = 1 + NONCE_FIELD_LEN + ptLen + TAG_LEN;
    if (total > MAX_FRAME_LEN) return 0;
    uint8_t nonce[AE_NONCE_LEN];
    uint8_t ad[3 + CHALLENGE_LEN];
    makeNonce(nonce, type, code, nonceField);
    size_t adLen = makeAd(ad, type, code, sessionBinding);
    out[0] = type;
    memcpy(out + 1, nonceField, NONCE_FIELD_LEN);
    uint8_t* ct = out + 1 + NONCE_FIELD_LEN;
    uint8_t* tag = ct + ptLen;
    if (!ae.encrypt(key, nonce, ad, adLen, pt, ptLen, ct, tag)) return 0;
    return total;
}

ErrorCode openFrame(AuthenticatedCipher& ae, const uint8_t key[KEY_LEN],
                    uint8_t type, uint16_t code, const uint8_t* sessionBinding,
                    const uint8_t* frame, size_t len, uint8_t* pt, size_t ptLen) {
    if (frame == NULL || len != 1 + NONCE_FIELD_LEN + ptLen + TAG_LEN || frame[0] != type) {
        return ERR_MALFORMED;
    }
    uint8_t nonce[AE_NONCE_LEN];
    uint8_t ad[3 + CHALLENGE_LEN];
    makeNonce(nonce, type, code, frame + 1);
    size_t adLen = makeAd(ad, type, code, sessionBinding);
    const uint8_t* ct = frame + 1 + NONCE_FIELD_LEN;
    const uint8_t* tag = ct + ptLen;
    if (!ae.decrypt(key, nonce, ad, adLen, ct, ptLen, tag, pt)) {
        secureZero(pt, ptLen);
        return ERR_BAD_TAG;
    }
    return ERR_NONE;
}

bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

void secureZero(void* p, size_t len) {
    volatile uint8_t* v = (volatile uint8_t*)p;
    while (len--) *v++ = 0;
}

}  // namespace task2
