// Task 2 wire format: authorization codes, frame types and frame helpers.
//
// Every frame fits in one nRF24L01+ payload (max 29 bytes here).
//
//   AUTH_CODE           [0x01][code hi][code lo]                    3 bytes
//   CHALLENGE           [0x02][nonce 4][E(challenge) 8][tag 8]     21 bytes
//   CHALLENGE_RESPONSE  [0x03][nonce 4][E(challenge) 8][tag 8]     21 bytes
//   KEY_OFFER           [0x04][nonce 4][E(Kr, KTx) 16][tag 8]      29 bytes
//   KEY_RETURN          [0x05][nonce 4][E(Kr, K1) 16][tag 8]       29 bytes
//   ACK                 [0x06][nonce 4][E(echo) 4][tag 8]          17 bytes
//   NACK                [0x07][reason]                              2 bytes
#ifndef TASK2_PROTOCOL_H
#define TASK2_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#include "task2/ae_interface.h"

namespace task2 {

// Authorization codes from the handout.
const uint16_t AUTH_CODE_AUTHENTICATION = 0xAAAA;  // 1010101010101010 (Fig. 2)
const uint16_t AUTH_CODE_DATA_EXCHANGE = 0xD5AB;   // 1101010110101011 (Fig. 3, not Task 2)
const uint16_t AUTH_CODE_KEY_EXCHANGE = 0xBDEF;    // 1011110111101111 (Fig. 4)

const size_t KEY_LEN = AE_KEY_LEN;
const size_t TAG_LEN = AE_TAG_LEN;
const size_t CHALLENGE_LEN = 8;    // 64-bit random challenge
const size_t NONCE_FIELD_LEN = 4;  // random part of the nonce sent on air
const size_t ACK_ECHO_LEN = NONCE_FIELD_LEN;
const size_t MAX_FRAME_LEN = 32;   // buffer size; real frames are <= 29

enum FrameType {
    FRAME_AUTH_CODE = 0x01,
    FRAME_CHALLENGE = 0x02,
    FRAME_CHALLENGE_RESPONSE = 0x03,
    FRAME_KEY_OFFER = 0x04,
    FRAME_KEY_RETURN = 0x05,
    FRAME_ACK = 0x06,
    FRAME_NACK = 0x07
};

// What happened to a frame given to handleFrame().
enum HandleResult {
    RESULT_IGNORED = 0,  // not a Task 2 frame (e.g. Fig. 3 data). Give it to another task.
    RESULT_ACCEPTED,     // valid and expected; protocol moved forward
    RESULT_REJECTED      // Task 2 frame, but bad / wrong order / failed check
};

enum ErrorCode {
    ERR_NONE = 0,
    ERR_WRONG_ORDER,        // frame type not expected in this state
    ERR_WRONG_AUTH_CODE,    // unknown or unexpected authorization code
    ERR_MALFORMED,          // wrong length
    ERR_BAD_TAG,            // AE tag check failed (tampered data or wrong key)
    ERR_WRONG_CHALLENGE,    // returned challenge differs from the sent one
    ERR_KEY_MISMATCH,       // returned Kr differs from the receiver's Kr
    ERR_BAD_ACK,            // ACK does not match our KEY_RETURN
    ERR_NOT_AUTHENTICATED,  // key exchange asked before authentication
    ERR_PEER_NACK,          // other board reported a failure
    ERR_RADIO,              // radio send failed or timed out
    ERR_CRYPTO              // AE engine refused the arguments
};

const char* errorName(ErrorCode e);
const char* frameName(uint8_t type);

// True if this frame belongs to Task 2. Fig. 3 frames (auth code 0xD5AB)
// and unknown frame types return false.
bool isTask2Frame(const uint8_t* frame, size_t len);

size_t buildAuthCodeFrame(uint8_t* out, uint16_t code);
bool parseAuthCodeFrame(const uint8_t* frame, size_t len, uint16_t* code);
size_t buildNackFrame(uint8_t* out, ErrorCode reason);

// Builds [type][nonceField][ciphertext][tag]. Returns frame length, 0 on error.
// sessionBinding is the 8-byte challenge from Fig. 2 (used in Fig. 4) or NULL.
size_t sealFrame(AuthenticatedCipher& ae, const uint8_t key[KEY_LEN],
                 uint8_t type, uint16_t code, const uint8_t* sessionBinding,
                 const uint8_t nonceField[NONCE_FIELD_LEN],
                 const uint8_t* pt, size_t ptLen, uint8_t* out);

// Checks length and tag, then decrypts into pt (ptLen bytes).
// Returns ERR_NONE, ERR_MALFORMED or ERR_BAD_TAG.
ErrorCode openFrame(AuthenticatedCipher& ae, const uint8_t key[KEY_LEN],
                    uint8_t type, uint16_t code, const uint8_t* sessionBinding,
                    const uint8_t* frame, size_t len, uint8_t* pt, size_t ptLen);

bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len);
void secureZero(void* p, size_t len);

}  // namespace task2

#endif
