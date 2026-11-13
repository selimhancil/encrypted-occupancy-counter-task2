// Task 2 on the Mbed LPC1768.
//
// Build the SAME project for both boards, with one difference:
//   transmitter board: TASK2_ROLE_TRANSMITTER 1
//   receiver board:    TASK2_ROLE_TRANSMITTER 0
//
// Needs: Task 1's nRF24L01P driver (nRF24L01P.h/.cpp) and Task 4's AE engine
// (task4_ae_engine.h with class Task4AeEngine). Before Task 4 is ready you
// can test the radio path with the fake engine: define
// TASK2_USE_FAKE_AE_FOR_BRINGUP and remove "test_support/*" from .mbedignore.
#include "mbed.h"
#include "nRF24L01P.h"

#include "keys_config.h"
#include "mbed_random.h"
#include "nrf24_radio.h"
#include "task2/runner.h"

#ifndef TASK2_ROLE_TRANSMITTER
#define TASK2_ROLE_TRANSMITTER 1
#endif

#if defined(TASK2_USE_FAKE_AE_FOR_BRINGUP)
#warning "Task 2: using the FAKE AE engine. Bring-up only, NOT secure."
#include "fake_ae.h"
static task2::FakeAuthenticatedCipher g_ae;
#else
#include "task4_ae_engine.h"  // provided by Task 4
static Task4AeEngine g_ae;
#endif

// LPC1768 SPI pins (Task 1 may change them): mosi, miso, sck, csn, ce, irq
static nRF24L01P g_nrf(p5, p6, p7, p8, p9, p10);
static Nrf24Radio g_radio(g_nrf);
static DigitalOut g_ledOk(LED1);
static DigitalOut g_ledFail(LED4);

static const uint32_t REPLY_TIMEOUT_MS = 500;

#if TASK2_ROLE_TRANSMITTER

int main() {
    MbedRandom rng(p20);
    task2::TransmitterKeys keys;
    memcpy(keys.k1, CONFIG_K1, 16);
    memcpy(keys.kTx, CONFIG_KTX, 16);
    task2::Transmitter tx(g_radio, g_ae, rng, keys);
    g_radio.begin(CONFIG_RADIO_ADDRESS);
    printf("\r\n[TX] Task 2 transmitter ready\r\n");

    while (true) {
        g_ledOk = 0;
        g_ledFail = 0;
        bool auth = task2::runAuthentication(tx, g_radio, REPLY_TIMEOUT_MS);
        printf("[TX] Fig.2 authentication: %s (%s)\r\n", auth ? "OK" : "FAILED",
               task2::errorName(tx.lastError()));
        if (auth) {
            bool key = task2::runKeyExchange(tx, g_radio, REPLY_TIMEOUT_MS);
            printf("[TX] Fig.4 key exchange:   %s (%s)\r\n", key ? "OK, ACK received" : "FAILED",
                   task2::errorName(tx.lastError()));
            if (key) {
                printf("[TX] Kr = ");
                for (int i = 0; i < 16; i++) printf("%02X", tx.receiverKey()[i]);
                printf("\r\n");
            }
            g_ledOk = key ? 1 : 0;
            g_ledFail = key ? 0 : 1;
        } else {
            g_ledFail = 1;
        }
        wait_us(5000000);  // try again every 5 s
    }
}

#else

int main() {
    MbedRandom rng(p20);
    task2::ReceiverKeys keys;
    memcpy(keys.k1, CONFIG_K1, 16);
    memcpy(keys.kTx, CONFIG_KTX, 16);
    memcpy(keys.kr, CONFIG_KR, 16);
    task2::Receiver rx(g_radio, g_ae, rng, keys);
    g_radio.begin(CONFIG_RADIO_ADDRESS);
    printf("\r\n[RX] Task 2 receiver ready\r\n");

    task2::Receiver::State last = rx.state();
    unsigned lastAcks = 0;
    while (true) {
        task2::pollReceiver(rx, g_radio, 50);
        if (rx.state() != last) {
            printf("[RX] state %s -> %s", task2::Receiver::stateName(last),
                   task2::Receiver::stateName(rx.state()));
            if (rx.state() == task2::Receiver::FAILED)
                printf(" (%s, NACK sent)", task2::errorName(rx.lastError()));
            printf("\r\n");
            last = rx.state();
        }
        if (rx.ackCount() != lastAcks) {
            printf("[RX] Kr verified, ACK sent (total %u)\r\n", rx.ackCount());
            lastAcks = rx.ackCount();
        }
        g_ledOk = rx.keyConfirmed() ? 1 : 0;
        g_ledFail = rx.state() == task2::Receiver::FAILED ? 1 : 0;
    }
}

#endif
