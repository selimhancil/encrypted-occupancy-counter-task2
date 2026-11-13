// Task 2, transmitter (TX) side.
//
// Fig. 2 Authentication:      startAuthentication(), then feed frames.
// Fig. 4 Private key exchange: startKeyExchange() (only after authentication).
//
// The class never blocks. Give every received frame to handleFrame().
// No heap, no exceptions, no STL: it runs on the LPC1768.
#ifndef TASK2_TRANSMITTER_H
#define TASK2_TRANSMITTER_H

#include "task2/ae_interface.h"
#include "task2/protocol.h"
#include "task2/radio_interface.h"
#include "task2/random_interface.h"

namespace task2 {

struct TransmitterKeys {
    uint8_t k1[KEY_LEN];   // shared key K1
    uint8_t kTx[KEY_LEN];  // transmitter key KTx (receiver also knows it)
};

class Transmitter {
public:
    enum State {
        IDLE,
        AUTH_WAIT_CODE_ECHO,   // sent auth code + challenge, wait for code copy
        AUTH_WAIT_RESPONSE,    // wait for challenge + tag
        AUTHENTICATED,         // Fig. 2 passed
        KEY_WAIT_CODE_ECHO,    // sent key-exchange code, wait for code copy
        KEY_WAIT_OFFER,        // wait for C = E(Kr, KTx) + tag
        KEY_WAIT_ACK,          // sent Ct = E(Kr, K1) + tag, wait for ACK
        KEY_CONFIRMED,         // Fig. 4 passed, Kr is ready
        FAILED
    };

    Transmitter(Radio& radio, AuthenticatedCipher& ae, RandomSource& rng,
                const TransmitterKeys& keys);
    ~Transmitter();

    bool startAuthentication();
    bool startKeyExchange();
    HandleResult handleFrame(const uint8_t* frame, size_t len);

    // Call when no answer came in time. Moves to FAILED if a protocol was running.
    void timeout();
    void reset();

    State state() const { return state_; }
    ErrorCode lastError() const { return lastError_; }
    bool isAuthenticated() const { return state_ == AUTHENTICATED || state_ == KEY_CONFIRMED; }
    bool hasReceiverKey() const { return state_ == KEY_CONFIRMED; }
    // Kr, valid only when hasReceiverKey() is true.
    const uint8_t* receiverKey() const { return hasReceiverKey() ? kr_ : NULL; }

    static const char* stateName(State s);

private:
    HandleResult fail(ErrorCode e);
    bool sendFrame(const uint8_t* f, size_t n);
    HandleResult onCodeEcho(const uint8_t* f, size_t len, uint16_t expected, State next);
    HandleResult onChallengeResponse(const uint8_t* f, size_t len);
    HandleResult onKeyOffer(const uint8_t* f, size_t len);
    HandleResult onAck(const uint8_t* f, size_t len);
    void clearSecrets();

    Radio& radio_;
    AuthenticatedCipher& ae_;
    RandomSource& rng_;
    TransmitterKeys keys_;
    State state_;
    ErrorCode lastError_;
    uint8_t challenge_[CHALLENGE_LEN];      // sent challenge = session binding
    uint8_t kr_[KEY_LEN];                   // Kr after successful exchange
    uint8_t krPending_[KEY_LEN];            // Kr before the ACK
    uint8_t returnNonce_[NONCE_FIELD_LEN];  // nonce of our KEY_RETURN (ACK must echo it)

    Transmitter(const Transmitter&);
    Transmitter& operator=(const Transmitter&);
};

}  // namespace task2

#endif
