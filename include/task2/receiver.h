// Task 2, receiver (RX) side. Reacts to frames from the transmitter.
//
// Fig. 2: verifies the challenge tag, sends the auth code copy and the
//         challenge back (protected with K1).
// Fig. 4: sends C = E(Kr, KTx) + tag, checks Ct = E(Kr, K1) + tag and sends
//         ACK ONLY if the tag is valid AND the returned Kr equals its own Kr.
#ifndef TASK2_RECEIVER_H
#define TASK2_RECEIVER_H

#include "task2/ae_interface.h"
#include "task2/protocol.h"
#include "task2/radio_interface.h"
#include "task2/random_interface.h"

namespace task2 {

struct ReceiverKeys {
    uint8_t k1[KEY_LEN];   // shared key K1
    uint8_t kTx[KEY_LEN];  // transmitter key KTx
    uint8_t kr[KEY_LEN];   // this receiver's private key Kr
};

class Receiver {
public:
    enum State {
        IDLE,
        AUTH_WAIT_CHALLENGE,  // got auth code, wait for E(challenge) + tag
        AUTHENTICATED,        // challenge verified and answered
        KEY_WAIT_RETURN,      // sent E(Kr, KTx), wait for E(Kr, K1)
        KEY_CONFIRMED,        // Kr verified, ACK sent
        FAILED
    };

    Receiver(Radio& radio, AuthenticatedCipher& ae, RandomSource& rng,
             const ReceiverKeys& keys);
    ~Receiver();

    HandleResult handleFrame(const uint8_t* frame, size_t len);
    void timeout();
    void reset();

    State state() const { return state_; }
    ErrorCode lastError() const { return lastError_; }
    bool isAuthenticated() const { return sessionValid_; }
    bool keyConfirmed() const { return state_ == KEY_CONFIRMED; }
    unsigned ackCount() const { return ackCount_; }

    static const char* stateName(State s);

private:
    HandleResult abortProtocol(ErrorCode e);
    HandleResult rejectOnly(ErrorCode e);
    bool sendFrame(const uint8_t* f, size_t n);
    HandleResult onAuthCode(uint16_t code);
    HandleResult onChallenge(const uint8_t* f, size_t len);
    HandleResult onKeyReturn(const uint8_t* f, size_t len);
    bool inProtocol() const { return state_ == AUTH_WAIT_CHALLENGE || state_ == KEY_WAIT_RETURN; }

    Radio& radio_;
    AuthenticatedCipher& ae_;
    RandomSource& rng_;
    ReceiverKeys keys_;
    State state_;
    ErrorCode lastError_;
    bool sessionValid_;
    unsigned ackCount_;
    uint8_t sessionChallenge_[CHALLENGE_LEN];

    Receiver(const Receiver&);
    Receiver& operator=(const Receiver&);
};

}  // namespace task2

#endif
