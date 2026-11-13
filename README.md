# Occupancy Counter System - Task 2: User Authorization and Key Verification

This repository holds Task 2 of the Encrypted Occupancy Counter project
(Embedded Systems, Fall 2026, Team 6).

Task 2 implements two protocols from the project handout, on both sides
(transmitter board and receiver board):

* **Fig. 2 - Authentication protocol**: authorization code, encrypted
  challenge, authentication tag, challenge check.
* **Fig. 4 - Private key exchange protocol**: Kr sent under KTx, tag check,
  Kr sent back under K1, Kr check, ACK.

The code is plain C++ with no heap, no exceptions and no STL, so it builds
for the **Mbed LPC1768** and on a normal computer.

## Quick start (Mac or Linux)

You need a C++ compiler and `make`. On a Mac, run `xcode-select --install`
once if `make` is missing.

```sh
./run_demo.sh
```

This builds everything, runs all tests, then runs the demo.
Other commands:

| Command          | What it does                                               |
|------------------|------------------------------------------------------------|
| `make demo`      | Run the TX + RX demo on one computer                        |
| `make test`      | Run all tests                                               |
| `make check`     | Tests + demo + strict C++03 build + LPC1768 compile check   |
| `make clean`     | Delete the `build/` folder                                  |

## What you should see

`make test` prints one line per test and ends with:

```
31/31 tests passed (160 checks)
```

`make demo` prints every frame that goes "on air" between TX and RX, the
state of both sides, and a PASS/FAIL line for each scenario. It ends with:

```
 SUMMARY: 9/9 scenarios behaved as expected -> ALL PASS
```

The correct flow looks like this:

```
  Fig. 2 Authentication:
    TX -> RX  AUTH_CODE          01 AA AA  code=1010101010101010
    TX -> RX  CHALLENGE          02 ... (21 bytes)
    RX -> TX  AUTH_CODE          01 AA AA  code=1010101010101010
    RX -> TX  CHALLENGE_RESPONSE 03 ... (21 bytes)
    [after Fig. 2] TX=AUTHENTICATED  RX=AUTHENTICATED
  Fig. 4 Private key exchange:
    TX -> RX  AUTH_CODE          01 BD EF  code=1011110111101111
    RX -> TX  AUTH_CODE          01 BD EF  code=1011110111101111
    RX -> TX  KEY_OFFER          04 ... (29 bytes)      <- C  = E(Kr, KTx) + tag
    TX -> RX  KEY_RETURN         05 ... (29 bytes)      <- Ct = E(Kr, K1)  + tag
    RX -> TX  ACK                06 ... (17 bytes)
    [after Fig. 4] TX=KEY_CONFIRMED  RX=KEY_CONFIRMED
```

Demo scenarios:

1. Correct flow (Fig. 2 then Fig. 4) - both sides succeed, one ACK
2. Wrong challenge returned - TX rejects
3. Corrupted authentication tag - RX rejects and sends NACK
4. Wrong key K1 on RX - authentication fails
5. Wrong key KTx on TX - key offer rejected, no ACK
6. Wrong authorization code (`1010101010101011`) - nobody is authenticated
7. Wrong message order (challenge before authorization code) - no success
8. TX sends back a wrong Kr (valid tag) - RX sends NACK, **no ACK**
9. Corrupted tag on E(Kr, K1) - RX sends NACK, **no ACK**

The tests cover these and more: truncated frames, replayed old responses,
replayed old ACK, replayed key offer from an old session, ACK too early,
key exchange before authentication, retry after failure, and the blocking
helpers used on the board (including timeout).

## Which files are Task 2

| File | What it is |
|------|------------|
| `include/task2/protocol.h`, `src/protocol.cpp` | Authorization codes, frame format, seal/open helpers |
| `include/task2/transmitter.h`, `src/transmitter.cpp` | TX side of Fig. 2 and Fig. 4 (state machine) |
| `include/task2/receiver.h`, `src/receiver.cpp` | RX side of Fig. 2 and Fig. 4 (state machine) |
| `include/task2/runner.h`, `src/runner.cpp` | Simple blocking helpers for the board main loop |
| `include/task2/radio_interface.h` | Interface **Task 1** must implement |
| `include/task2/ae_interface.h` | Interface **Task 4** must implement |
| `include/task2/random_interface.h` | Random byte source |
| `mbed/main.cpp` | LPC1768 program (TX or RX role) |
| `mbed/nrf24_radio.h` | Example Task 1 adapter for the nRF24L01P driver |
| `mbed/mbed_random.h` | Random bytes on the LPC1768 |
| `mbed/keys_config.h` | K1, KTx, Kr and radio address for both boards |

Only for the PC (never on the board):

| File | What it is |
|------|------------|
| `test_support/fake_ae.*` | **FAKE** AE engine for tests. Not secure. |
| `test_support/sim_link.h` | In-memory radio link + PC random source |
| `tests/test_task2.cpp` | All tests |
| `demo/demo_main.cpp` | The PC demo |
| `tools/mbed_stub/` | Empty stand-ins for `mbed.h` etc., only for `make mbed-check` |

## What I need from my teammates

### Task 1 (radio)

Implement `task2::Radio` from `include/task2/radio_interface.h`:

```cpp
bool   send(const uint8_t* data, size_t len);                     // len 1..31
size_t receive(uint8_t* buf, size_t maxLen, uint32_t timeoutMs);  // 0 = timeout
```

* The other board must get exactly the same bytes and length.
  Task 2 frames are at most 29 bytes, so they fit in one nRF24L01+ payload.
* `mbed/nrf24_radio.h` is a working example on top of the nRF24L01P driver:
  it sends a fixed 32-byte payload as `[length][frame][padding]`.
  Task 1 can use it as is or replace it.
* Pins in `mbed/main.cpp` are `nRF24L01P(p5, p6, p7, p8, p9, p10)`
  (mosi, miso, sck, csn, ce, irq). Change them if your wiring is different.

### Task 4 (AE engine)

Implement `task2::AuthenticatedCipher` from `include/task2/ae_interface.h`,
in a header called `task4_ae_engine.h` with a class called `Task4AeEngine`:

```cpp
bool encrypt(key[16], nonce[12], ad, adLen, pt, ptLen, ct /*ptLen bytes*/, tag[8]);
bool decrypt(key[16], nonce[12], ad, adLen, ct, ctLen, tag[8], pt /*ctLen bytes*/);
```

* `decrypt()` must return `true` **only** if the recomputed tag equals the
  received tag (handout section G). Task 2 trusts this result.
* Sizes follow the handout: 128-bit key, 96-bit nonce, 64-bit tag.
* Task 2 uses associated data (3 or 11 bytes) and plaintext of 4, 8 or 16 bytes.

### Main loop / other tasks

`handleFrame()` returns `RESULT_IGNORED` for frames that are not Task 2
(for example the Fig. 3 data code `1101010110101011`). Give those frames to
the Fig. 3 / data handler. Frame type bytes `0x01`-`0x07` are used by Task 2.

## Wire format

| Frame | Bytes | Content |
|-------|-------|---------|
| AUTH_CODE | 3 | `01` + 16-bit code |
| CHALLENGE | 21 | `02` + nonce(4) + E(challenge, K1)(8) + tag(8) |
| CHALLENGE_RESPONSE | 21 | `03` + nonce(4) + E(challenge, K1)(8) + tag(8) |
| KEY_OFFER | 29 | `04` + nonce(4) + E(Kr, KTx)(16) + tag(8) |
| KEY_RETURN | 29 | `05` + nonce(4) + E(Kr, K1)(16) + tag(8) |
| ACK | 17 | `06` + nonce(4) + E(echo, K1)(4) + tag(8) |
| NACK | 2 | `07` + reason code |

Authorization codes: `1010101010101010` = `0xAAAA` (Fig. 2),
`1011110111101111` = `0xBDEF` (Fig. 4), `1101010110101011` = `0xD5AB`
(Fig. 3, not Task 2).

## Assumptions (things the handout does not say)

1. **Challenge** is 8 random bytes (64 bits).
2. **Fig. 2 step 6**: the receiver sends the challenge back **protected with
   AE under K1** (new nonce, new tag), not in plain text. The transmitter
   checks the tag first, then compares the challenge.
3. **Nonce**: 4 random bytes are sent in each frame. The full 96-bit nonce is
   `[frame type][code(2)]['T']['2'][0 0 0][4 random bytes]`, so TX and RX
   messages never share a nonce.
4. **Associated data** = `[frame type][code(2)]`. In Fig. 4 the 8-byte
   challenge from Fig. 2 is added, so a key-exchange message from an old
   session can not be replayed.
5. **Key exchange needs authentication first** (order of Fig. 5). Both sides
   refuse Fig. 4 if Fig. 2 did not pass.
6. **KTx** is a pre-shared key that both boards know. **Kr** lives on the
   receiver. After a good exchange the transmitter also has Kr.
7. **Kr check (Fig. 4 step 6)**: after the tag check, the receiver also
   compares the returned Kr with its own Kr. ACK is sent only if both pass.
8. **ACK is authenticated**: it carries E(nonce of KEY_RETURN, K1) and a tag,
   so a fake or old ACK is rejected. The transmitter keeps Kr only after a
   valid ACK.
9. **Failures**: on a bad frame in the middle of a protocol the side goes to
   `FAILED` (secrets cleared). The receiver sends a NACK with a reason; NACK
   never leads to success. A bad frame when no protocol is running is
   rejected and the state does not change.
10. A new `1010101010101010` code always restarts authentication on the
    receiver (so the transmitter can retry after a timeout).
11. Random numbers on the LPC1768 come from a floating analog pin plus timer
    jitter (`p20` by default; it must not be connected).

## Testing with two boards

1. Add Task 1's `nRF24L01P.h/.cpp` and Task 4's `task4_ae_engine.h/.cpp` to
   the Mbed project together with this repository.
2. Use the same `mbed/keys_config.h` on both boards.
3. Build with `TASK2_ROLE_TRANSMITTER 1` for board A and `0` for board B
   (top of `mbed/main.cpp`). Open both serial terminals (9600 baud).
4. Expected output:
   * TX: `[TX] Fig.2 authentication: OK`, `[TX] Fig.4 key exchange: OK, ACK received`, and the Kr value.
   * RX: states `AUTH_WAIT_CHALLENGE -> AUTHENTICATED -> KEY_WAIT_RETURN -> KEY_CONFIRMED`, and `Kr verified, ACK sent`.
   * LED1 on = success, LED4 on = failure.
5. Negative tests on hardware:
   * Change one byte of `CONFIG_K1` on one board -> authentication fails.
   * Change one byte of `CONFIG_KTX` on one board -> key exchange fails, no ACK.
   * Turn off the RX board -> TX reports a timeout (`radio error or timeout`).
6. **Before Task 4 is ready**: you can test the radio path with the fake
   engine. Define `TASK2_USE_FAKE_AE_FOR_BRINGUP` and remove the
   `test_support/*` line from `.mbedignore`. Do not use this in the final demo.

`.mbedignore` keeps the PC-only folders (tests, demo, fake engine) out of
the Mbed build.

## Known limits

* Security depends on Task 4's AE engine and on keeping K1/KTx secret.
* The 4-byte random nonce part can repeat after many thousands of messages;
  this is fine for a class demo.
* The hardware run has not been done yet: it needs two boards, Task 1's
  radio code and Task 4's AE engine.
