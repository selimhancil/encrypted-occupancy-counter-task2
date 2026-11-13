#include "task2/transmitter.h"

#include <string.h>

namespace task2 {

Transmitter::Transmitter(Radio& radio, AuthenticatedCipher& ae, RandomSource& rng,
                         const TransmitterKeys& keys)
    : radio_(radio), ae_(ae), rng_(rng), keys_(keys), state_(IDLE), lastError_(ERR_NONE) {
    clearSecrets();
}

Transmitter::~Transmitter() {
    clearSecrets();
    secureZero(&keys_, sizeof(keys_));
}

const char* Transmitter::stateName(State s) {
    switch (s) {
        case IDLE: return "IDLE";
        case AUTH_WAIT_CODE_ECHO: return "AUTH_WAIT_CODE_ECHO";
        case AUTH_WAIT_RESPONSE: return "AUTH_WAIT_RESPONSE";
        case AUTHENTICATED: return "AUTHENTICATED";
        case KEY_WAIT_CODE_ECHO: return "KEY_WAIT_CODE_ECHO";
        case KEY_WAIT_OFFER: return "KEY_WAIT_OFFER";
        case KEY_WAIT_ACK: return "KEY_WAIT_ACK";
        case KEY_CONFIRMED: return "KEY_CONFIRMED";
        case FAILED: return "FAILED";
    }
    return "?";
}

void Transmitter::clearSecrets() {
    secureZero(challenge_, sizeof(challenge_));
    secureZero(kr_, sizeof(kr_));
    secureZero(krPending_, sizeof(krPending_));
    secureZero(returnNonce_, sizeof(returnNonce_));
}

void Transmitter::reset() {
    clearSecrets();
    state_ = IDLE;
    lastError_ = ERR_NONE;
}

HandleResult Transmitter::fail(ErrorCode e) {
    clearSecrets();
    state_ = FAILED;
    lastError_ = e;
    return RESULT_REJECTED;
}

bool Transmitter::sendFrame(const uint8_t* f, size_t n) {
    if (n == 0) {
        fail(ERR_CRYPTO);
        return false;
    }
    if (!radio_.send(f, n)) {
        fail(ERR_RADIO);
        return false;
    }
    return true;
}

void Transmitter::timeout() {
    if (state_ == AUTH_WAIT_CODE_ECHO || state_ == AUTH_WAIT_RESPONSE ||
        state_ == KEY_WAIT_CODE_ECHO || state_ == KEY_WAIT_OFFER || state_ == KEY_WAIT_ACK) {
        fail(ERR_RADIO);
    }
}

// Fig. 2 steps 1-3: send auth code, then C = E(Challenge, K1) + tag.
bool Transmitter::startAuthentication() {
    clearSecrets();
    lastError_ = ERR_NONE;
    rng_.fill(challenge_, CHALLENGE_LEN);

    uint8_t f[MAX_FRAME_LEN];
    if (!sendFrame(f, buildAuthCodeFrame(f, AUTH_CODE_AUTHENTICATION))) return false;

    uint8_t nonceField[NONCE_FIELD_LEN];
    rng_.fill(nonceField, NONCE_FIELD_LEN);
    size_t n = sealFrame(ae_, keys_.k1, FRAME_CHALLENGE, AUTH_CODE_AUTHENTICATION, NULL,
                         nonceField, challenge_, CHALLENGE_LEN, f);
    if (!sendFrame(f, n)) return false;
    state_ = AUTH_WAIT_CODE_ECHO;
    return true;
}

// Fig. 4 step 1: send the key-exchange auth code. Needs a passed Fig. 2.
bool Transmitter::startKeyExchange() {
    if (!isAuthenticated()) {
        lastError_ = ERR_NOT_AUTHENTICATED;
        return false;
    }
    secureZero(kr_, sizeof(kr_));
    secureZero(krPending_, sizeof(krPending_));
    lastError_ = ERR_NONE;
    uint8_t f[MAX_FRAME_LEN];
    if (!sendFrame(f, buildAuthCodeFrame(f, AUTH_CODE_KEY_EXCHANGE))) return false;
    state_ = KEY_WAIT_CODE_ECHO;
    return true;
}

HandleResult Transmitter::handleFrame(const uint8_t* f, size_t len) {
    if (!isTask2Frame(f, len)) return RESULT_IGNORED;
    switch (state_) {
        case AUTH_WAIT_CODE_ECHO:
            return onCodeEcho(f, len, AUTH_CODE_AUTHENTICATION, AUTH_WAIT_RESPONSE);
        case AUTH_WAIT_RESPONSE:
            return onChallengeResponse(f, len);
        case KEY_WAIT_CODE_ECHO:
            return onCodeEcho(f, len, AUTH_CODE_KEY_EXCHANGE, KEY_WAIT_OFFER);
        case KEY_WAIT_OFFER:
            return onKeyOffer(f, len);
        case KEY_WAIT_ACK:
            return onAck(f, len);
        default:
            // No protocol is running: refuse the frame, keep the state and
            // keep lastError() pointing at the real reason of a failure.
            return RESULT_REJECTED;
    }
}

static ErrorCode typeError(const uint8_t* f, uint8_t expected) {
    if (f[0] == expected) return ERR_NONE;
    if (f[0] == FRAME_NACK) return ERR_PEER_NACK;
    return ERR_WRONG_ORDER;
}

// Fig. 2 step 5 / Fig. 4 step 2: receiver sends a copy of the auth code.
HandleResult Transmitter::onCodeEcho(const uint8_t* f, size_t len, uint16_t expected,
                                     State next) {
    ErrorCode e = typeError(f, FRAME_AUTH_CODE);
    if (e != ERR_NONE) return fail(e);
    uint16_t code = 0;
    if (!parseAuthCodeFrame(f, len, &code)) return fail(ERR_MALFORMED);
    if (code != expected) return fail(ERR_WRONG_AUTH_CODE);
    state_ = next;
    return RESULT_ACCEPTED;
}

// Fig. 2 steps 6-7: check the tag, then compare the challenge.
HandleResult Transmitter::onChallengeResponse(const uint8_t* f, size_t len) {
    ErrorCode e = typeError(f, FRAME_CHALLENGE_RESPONSE);
    if (e != ERR_NONE) return fail(e);
    uint8_t got[CHALLENGE_LEN];
    e = openFrame(ae_, keys_.k1, FRAME_CHALLENGE_RESPONSE, AUTH_CODE_AUTHENTICATION, NULL,
                  f, len, got, CHALLENGE_LEN);
    if (e != ERR_NONE) return fail(e);
    bool same = constantTimeEqual(got, challenge_, CHALLENGE_LEN);
    secureZero(got, sizeof(got));
    if (!same) return fail(ERR_WRONG_CHALLENGE);
    state_ = AUTHENTICATED;
    return RESULT_ACCEPTED;
}

// Fig. 4 steps 3-5: verify tag, Kr = D(C, KTx), send Ct = E(Kr, K1) + tag.
HandleResult Transmitter::onKeyOffer(const uint8_t* f, size_t len) {
    ErrorCode e = typeError(f, FRAME_KEY_OFFER);
    if (e != ERR_NONE) return fail(e);
    e = openFrame(ae_, keys_.kTx, FRAME_KEY_OFFER, AUTH_CODE_KEY_EXCHANGE, challenge_,
                  f, len, krPending_, KEY_LEN);
    if (e != ERR_NONE) return fail(e);

    uint8_t out[MAX_FRAME_LEN];
    rng_.fill(returnNonce_, NONCE_FIELD_LEN);
    size_t n = sealFrame(ae_, keys_.k1, FRAME_KEY_RETURN, AUTH_CODE_KEY_EXCHANGE, challenge_,
                         returnNonce_, krPending_, KEY_LEN, out);
    if (!sendFrame(out, n)) return RESULT_REJECTED;
    state_ = KEY_WAIT_ACK;
    return RESULT_ACCEPTED;
}

// Fig. 4 step 6: the ACK must carry a valid tag and echo our KEY_RETURN nonce.
HandleResult Transmitter::onAck(const uint8_t* f, size_t len) {
    ErrorCode e = typeError(f, FRAME_ACK);
    if (e != ERR_NONE) return fail(e);
    uint8_t echo[ACK_ECHO_LEN];
    e = openFrame(ae_, keys_.k1, FRAME_ACK, AUTH_CODE_KEY_EXCHANGE, challenge_,
                  f, len, echo, ACK_ECHO_LEN);
    if (e != ERR_NONE) return fail(e == ERR_BAD_TAG ? ERR_BAD_ACK : e);
    if (!constantTimeEqual(echo, returnNonce_, ACK_ECHO_LEN)) return fail(ERR_BAD_ACK);
    memcpy(kr_, krPending_, KEY_LEN);
    secureZero(krPending_, sizeof(krPending_));
    state_ = KEY_CONFIRMED;
    return RESULT_ACCEPTED;
}

}  // namespace task2
