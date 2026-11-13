#include "task2/receiver.h"

#include <string.h>

namespace task2 {

Receiver::Receiver(Radio& radio, AuthenticatedCipher& ae, RandomSource& rng,
                   const ReceiverKeys& keys)
    : radio_(radio), ae_(ae), rng_(rng), keys_(keys), state_(IDLE), lastError_(ERR_NONE),
      sessionValid_(false), ackCount_(0) {
    secureZero(sessionChallenge_, sizeof(sessionChallenge_));
}

Receiver::~Receiver() {
    secureZero(sessionChallenge_, sizeof(sessionChallenge_));
    secureZero(&keys_, sizeof(keys_));
}

const char* Receiver::stateName(State s) {
    switch (s) {
        case IDLE: return "IDLE";
        case AUTH_WAIT_CHALLENGE: return "AUTH_WAIT_CHALLENGE";
        case AUTHENTICATED: return "AUTHENTICATED";
        case KEY_WAIT_RETURN: return "KEY_WAIT_RETURN";
        case KEY_CONFIRMED: return "KEY_CONFIRMED";
        case FAILED: return "FAILED";
    }
    return "?";
}

void Receiver::reset() {
    secureZero(sessionChallenge_, sizeof(sessionChallenge_));
    sessionValid_ = false;
    state_ = IDLE;
    lastError_ = ERR_NONE;
}

void Receiver::timeout() {
    if (inProtocol()) abortProtocol(ERR_RADIO);
}

bool Receiver::sendFrame(const uint8_t* f, size_t n) {
    if (n == 0) {
        abortProtocol(ERR_CRYPTO);
        return false;
    }
    if (!radio_.send(f, n)) {
        abortProtocol(ERR_RADIO);
        return false;
    }
    return true;
}

// Failure in the middle of a protocol: drop the session, send NACK, never ACK.
HandleResult Receiver::abortProtocol(ErrorCode e) {
    secureZero(sessionChallenge_, sizeof(sessionChallenge_));
    sessionValid_ = false;
    state_ = FAILED;
    lastError_ = e;
    uint8_t f[MAX_FRAME_LEN];
    radio_.send(f, buildNackFrame(f, e));
    return RESULT_REJECTED;
}

// Bad frame while no protocol is running: send NACK, keep the state.
HandleResult Receiver::rejectOnly(ErrorCode e) {
    lastError_ = e;
    uint8_t f[MAX_FRAME_LEN];
    radio_.send(f, buildNackFrame(f, e));
    return RESULT_REJECTED;
}

HandleResult Receiver::handleFrame(const uint8_t* f, size_t len) {
    if (!isTask2Frame(f, len)) return RESULT_IGNORED;

    if (f[0] == FRAME_AUTH_CODE) {
        uint16_t code = 0;
        if (!parseAuthCodeFrame(f, len, &code)) {
            return inProtocol() ? abortProtocol(ERR_MALFORMED) : rejectOnly(ERR_MALFORMED);
        }
        return onAuthCode(code);
    }

    switch (state_) {
        case AUTH_WAIT_CHALLENGE: return onChallenge(f, len);
        case KEY_WAIT_RETURN: return onKeyReturn(f, len);
        default: return rejectOnly(ERR_WRONG_ORDER);
    }
}

HandleResult Receiver::onAuthCode(uint16_t code) {
    if (code == AUTH_CODE_AUTHENTICATION) {
        // Fig. 2 step 1. Always (re)starts authentication; this alone never
        // gives a success state.
        secureZero(sessionChallenge_, sizeof(sessionChallenge_));
        sessionValid_ = false;
        lastError_ = ERR_NONE;
        state_ = AUTH_WAIT_CHALLENGE;
        return RESULT_ACCEPTED;
    }
    if (code == AUTH_CODE_KEY_EXCHANGE) {
        if (!sessionValid_) {
            return inProtocol() ? abortProtocol(ERR_NOT_AUTHENTICATED)
                                : rejectOnly(ERR_NOT_AUTHENTICATED);
        }
        // Fig. 4 step 2: copy of the code, then C = E(Kr, KTx) + tag.
        uint8_t out[MAX_FRAME_LEN];
        if (!sendFrame(out, buildAuthCodeFrame(out, AUTH_CODE_KEY_EXCHANGE))) {
            return RESULT_REJECTED;
        }
        uint8_t nonceField[NONCE_FIELD_LEN];
        rng_.fill(nonceField, NONCE_FIELD_LEN);
        size_t n = sealFrame(ae_, keys_.kTx, FRAME_KEY_OFFER, AUTH_CODE_KEY_EXCHANGE,
                             sessionChallenge_, nonceField, keys_.kr, KEY_LEN, out);
        if (!sendFrame(out, n)) return RESULT_REJECTED;
        lastError_ = ERR_NONE;
        state_ = KEY_WAIT_RETURN;
        return RESULT_ACCEPTED;
    }
    return inProtocol() ? abortProtocol(ERR_WRONG_AUTH_CODE) : rejectOnly(ERR_WRONG_AUTH_CODE);
}

// Fig. 2 steps 4-6.
HandleResult Receiver::onChallenge(const uint8_t* f, size_t len) {
    if (f[0] != FRAME_CHALLENGE) return abortProtocol(ERR_WRONG_ORDER);
    uint8_t challenge[CHALLENGE_LEN];
    ErrorCode e = openFrame(ae_, keys_.k1, FRAME_CHALLENGE, AUTH_CODE_AUTHENTICATION, NULL,
                            f, len, challenge, CHALLENGE_LEN);
    if (e != ERR_NONE) return abortProtocol(e);

    uint8_t out[MAX_FRAME_LEN];
    if (!sendFrame(out, buildAuthCodeFrame(out, AUTH_CODE_AUTHENTICATION))) {
        secureZero(challenge, sizeof(challenge));
        return RESULT_REJECTED;
    }
    uint8_t nonceField[NONCE_FIELD_LEN];
    rng_.fill(nonceField, NONCE_FIELD_LEN);
    size_t n = sealFrame(ae_, keys_.k1, FRAME_CHALLENGE_RESPONSE, AUTH_CODE_AUTHENTICATION,
                         NULL, nonceField, challenge, CHALLENGE_LEN, out);
    memcpy(sessionChallenge_, challenge, CHALLENGE_LEN);
    secureZero(challenge, sizeof(challenge));
    if (!sendFrame(out, n)) return RESULT_REJECTED;
    sessionValid_ = true;
    state_ = AUTHENTICATED;
    return RESULT_ACCEPTED;
}

// Fig. 4 step 6: verify tag, Kr' = D(Ct, K1), compare with own Kr, then ACK.
HandleResult Receiver::onKeyReturn(const uint8_t* f, size_t len) {
    if (f[0] != FRAME_KEY_RETURN) return abortProtocol(ERR_WRONG_ORDER);
    uint8_t kr[KEY_LEN];
    ErrorCode e = openFrame(ae_, keys_.k1, FRAME_KEY_RETURN, AUTH_CODE_KEY_EXCHANGE,
                            sessionChallenge_, f, len, kr, KEY_LEN);
    if (e != ERR_NONE) return abortProtocol(e);
    bool same = constantTimeEqual(kr, keys_.kr, KEY_LEN);
    secureZero(kr, sizeof(kr));
    if (!same) return abortProtocol(ERR_KEY_MISMATCH);

    // ACK = E(nonce of the KEY_RETURN frame, K1) + tag, so an old ACK can not be replayed.
    uint8_t out[MAX_FRAME_LEN];
    uint8_t nonceField[NONCE_FIELD_LEN];
    rng_.fill(nonceField, NONCE_FIELD_LEN);
    size_t n = sealFrame(ae_, keys_.k1, FRAME_ACK, AUTH_CODE_KEY_EXCHANGE, sessionChallenge_,
                         nonceField, f + 1, ACK_ECHO_LEN, out);
    if (!sendFrame(out, n)) return RESULT_REJECTED;
    ackCount_++;
    state_ = KEY_CONFIRMED;
    return RESULT_ACCEPTED;
}

}  // namespace task2
