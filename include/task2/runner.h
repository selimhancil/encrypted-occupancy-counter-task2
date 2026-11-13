// Simple blocking helpers for the main loop on the board.
#ifndef TASK2_RUNNER_H
#define TASK2_RUNNER_H

#include "task2/receiver.h"
#include "task2/transmitter.h"

namespace task2 {

// Runs Fig. 2 on the transmitter board. timeoutMs is the wait for each reply.
// Returns true only if the transmitter reaches AUTHENTICATED.
bool runAuthentication(Transmitter& tx, Radio& radio, uint32_t timeoutMs);

// Runs Fig. 4 on the transmitter board (after runAuthentication).
// Returns true only if the transmitter reaches KEY_CONFIRMED.
bool runKeyExchange(Transmitter& tx, Radio& radio, uint32_t timeoutMs);

// Receiver board: wait for one frame and handle it. Returns the result,
// or RESULT_IGNORED if nothing arrived.
HandleResult pollReceiver(Receiver& rx, Radio& radio, uint32_t timeoutMs);

}  // namespace task2

#endif
