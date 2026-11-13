// PC tests for Task 2 (authentication + private key exchange).
// Uses the FAKE AE engine and the in-memory link from test_support/.
#include <cstdio>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "fake_ae.h"
#include "sim_link.h"
#include "task2/runner.h"

using namespace task2;

static int g_failed = 0;
static int g_checks = 0;
static bool g_testOk = true;

#define CHECK(cond)                                                              \
    do {                                                                         \
        g_checks++;                                                              \
        if (!(cond)) {                                                           \
            g_testOk = false;                                                    \
            std::printf("    CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                        \
    } while (0)

static void fillKey(uint8_t* k, uint8_t v) { std::memset(k, v, KEY_LEN); }

// One TX board + one RX board connected by the in-memory link.
struct World {
    SimLink link;
    FakeAuthenticatedCipher ae;
    PcRandom rngTx{1234};
    PcRandom rngRx{5678};
    TransmitterKeys txKeys;
    ReceiverKeys rxKeys;
    Transmitter* tx = nullptr;
    Receiver* rx = nullptr;
    std::vector<std::pair<Direction, Bytes>> sent;  // every frame that went on air
    std::function<bool(Direction, Bytes&)> tamper;

    World(uint8_t txK1 = 0x11, uint8_t txKtx = 0x22, uint8_t rxK1 = 0x11, uint8_t rxKtx = 0x22,
          uint8_t rxKr = 0x33) {
        fillKey(txKeys.k1, txK1);
        fillKey(txKeys.kTx, txKtx);
        fillKey(rxKeys.k1, rxK1);
        fillKey(rxKeys.kTx, rxKtx);
        fillKey(rxKeys.kr, rxKr);
        rxKeys.kr[0] = 0xC0;  // make Kr a little less regular
        tx = new Transmitter(link.txRadio, ae, rngTx, txKeys);
        rx = new Receiver(link.rxRadio, ae, rngRx, rxKeys);
        link.onSend = [this](Direction d, Bytes& f) {
            if (tamper && !tamper(d, f)) return false;
            sent.push_back(std::make_pair(d, f));
            return true;
        };
    }
    ~World() {
        delete tx;
        delete rx;
    }
    void pump() { link.pump(*tx, *rx); }
    bool authenticate() {
        tx->startAuthentication();
        pump();
        return tx->state() == Transmitter::AUTHENTICATED && rx->isAuthenticated();
    }
    int count(Direction d, uint8_t type) const {
        int n = 0;
        for (auto& p : sent)
            if (p.first == d && !p.second.empty() && p.second[0] == type) n++;
        return n;
    }
    // Build a frame that is correctly sealed with K1 but carries chosen data.
    Bytes seal(uint8_t type, uint16_t code, const uint8_t* binding, const uint8_t* pt,
               size_t ptLen, const uint8_t* key) {
        uint8_t out[MAX_FRAME_LEN];
        uint8_t nf[4] = {9, 9, 9, 9};
        size_t n = sealFrame(ae, key, type, code, binding, nf, pt, ptLen, out);
        return Bytes(out, out + n);
    }
};

static bool noAckSent(const World& w) { return w.count(RX_TO_TX, FRAME_ACK) == 0; }

// ---------------- Fig. 2: authentication ----------------

static void test_auth_happy_path() {
    World w;
    CHECK(w.authenticate());
    CHECK(w.tx->lastError() == ERR_NONE);
    CHECK(w.rx->state() == Receiver::AUTHENTICATED);
    // Message order from Fig. 2.
    CHECK(w.sent.size() == 4);
    CHECK(w.sent[0].first == TX_TO_RX && w.sent[0].second == Bytes({FRAME_AUTH_CODE, 0xAA, 0xAA}));
    CHECK(w.sent[1].first == TX_TO_RX && w.sent[1].second[0] == FRAME_CHALLENGE);
    CHECK(w.sent[2].first == RX_TO_TX && w.sent[2].second == Bytes({FRAME_AUTH_CODE, 0xAA, 0xAA}));
    CHECK(w.sent[3].first == RX_TO_TX && w.sent[3].second[0] == FRAME_CHALLENGE_RESPONSE);
    for (auto& p : w.sent) CHECK(p.second.size() <= 29);
}

static void test_auth_wrong_challenge() {
    // RX answers with a valid tag but a different challenge.
    World w;
    w.tamper = [&](Direction d, Bytes& f) {
        if (d == RX_TO_TX && f[0] == FRAME_CHALLENGE_RESPONSE) {
            uint8_t other[CHALLENGE_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};
            f = w.seal(FRAME_CHALLENGE_RESPONSE, AUTH_CODE_AUTHENTICATION, nullptr, other,
                       CHALLENGE_LEN, w.txKeys.k1);
        }
        return true;
    };
    CHECK(!w.authenticate());
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(w.tx->lastError() == ERR_WRONG_CHALLENGE);
    CHECK(!w.tx->isAuthenticated());
}

static void test_auth_corrupted_tag_on_challenge() {
    World w;
    w.tamper = [](Direction d, Bytes& f) {
        if (d == TX_TO_RX && f[0] == FRAME_CHALLENGE) f.back() ^= 0x01;  // last tag byte
        return true;
    };
    CHECK(!w.authenticate());
    CHECK(w.rx->state() == Receiver::FAILED);
    CHECK(w.rx->lastError() == ERR_BAD_TAG);
    CHECK(!w.rx->isAuthenticated());
    CHECK(w.count(RX_TO_TX, FRAME_CHALLENGE_RESPONSE) == 0);  // RX did not answer
    CHECK(w.count(RX_TO_TX, FRAME_NACK) == 1);
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(w.tx->lastError() == ERR_PEER_NACK);
}

static void test_auth_corrupted_ciphertext_on_challenge() {
    World w;
    w.tamper = [](Direction d, Bytes& f) {
        if (d == TX_TO_RX && f[0] == FRAME_CHALLENGE) f[6] ^= 0x80;  // ciphertext byte
        return true;
    };
    CHECK(!w.authenticate());
    CHECK(w.rx->lastError() == ERR_BAD_TAG);
    CHECK(!w.tx->isAuthenticated());
}

static void test_auth_corrupted_tag_on_response() {
    World w;
    w.tamper = [](Direction d, Bytes& f) {
        if (d == RX_TO_TX && f[0] == FRAME_CHALLENGE_RESPONSE) f.back() ^= 0xFF;
        return true;
    };
    CHECK(!w.authenticate());
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(w.tx->lastError() == ERR_BAD_TAG);
}

static void test_auth_wrong_k1() {
    World w(0x11, 0x22, /*rxK1=*/0x99, 0x22, 0x33);
    CHECK(!w.authenticate());
    CHECK(w.rx->lastError() == ERR_BAD_TAG);
    CHECK(!w.rx->isAuthenticated());
    CHECK(!w.tx->isAuthenticated());
}

static void test_auth_wrong_authorization_code() {
    // First frame carries 1010101010101011 instead of 1010101010101010.
    World w;
    w.tamper = [](Direction d, Bytes& f) {
        if (d == TX_TO_RX && f[0] == FRAME_AUTH_CODE) f[2] = 0xAB;
        return true;
    };
    CHECK(!w.authenticate());
    CHECK(w.rx->state() == Receiver::IDLE);  // never started
    CHECK(!w.rx->isAuthenticated());
    CHECK(w.count(RX_TO_TX, FRAME_CHALLENGE_RESPONSE) == 0);
    CHECK(w.tx->state() == Transmitter::FAILED);
}

static void test_auth_wrong_code_in_echo() {
    World w;
    w.tamper = [](Direction d, Bytes& f) {
        if (d == RX_TO_TX && f[0] == FRAME_AUTH_CODE) {
            f[1] = 0xBD;
            f[2] = 0xEF;
        }
        return true;
    };
    CHECK(!w.authenticate());
    CHECK(w.tx->lastError() == ERR_WRONG_AUTH_CODE);
}

static void test_auth_challenge_without_auth_code() {
    World w;
    w.tamper = [](Direction d, Bytes& f) { return !(d == TX_TO_RX && f[0] == FRAME_AUTH_CODE); };
    CHECK(!w.authenticate());
    CHECK(w.rx->lastError() == ERR_WRONG_ORDER);
    CHECK(!w.rx->isAuthenticated());
    CHECK(w.count(RX_TO_TX, FRAME_CHALLENGE_RESPONSE) == 0);
    CHECK(!w.tx->isAuthenticated());
}

static void test_auth_tx_frames_swapped() {
    // CHALLENGE arrives before the authorization code.
    World w;
    w.tx->startAuthentication();
    auto& q = w.link.queue(TX_TO_RX);
    CHECK(q.size() == 2);
    std::swap(q[0], q[1]);
    w.pump();
    CHECK(!w.tx->isAuthenticated());
    CHECK(w.count(RX_TO_TX, FRAME_CHALLENGE_RESPONSE) == 0);
}

static void test_auth_response_before_echo() {
    World w;
    w.tx->startAuthentication();
    // Deliver the two TX frames to RX by hand, then swap RX's two answers.
    auto& toRx = w.link.queue(TX_TO_RX);
    while (!toRx.empty()) {
        Bytes f = toRx.front();
        toRx.pop_front();
        w.rx->handleFrame(f.data(), f.size());
    }
    auto& toTx = w.link.queue(RX_TO_TX);
    CHECK(toTx.size() == 2);
    std::swap(toTx[0], toTx[1]);
    w.pump();
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(w.tx->lastError() == ERR_WRONG_ORDER);
}

static void test_auth_replayed_old_response() {
    World w;
    CHECK(w.authenticate());
    Bytes oldResponse = w.sent[3].second;
    w.tamper = [&](Direction d, Bytes& f) {
        if (d == RX_TO_TX && f[0] == FRAME_CHALLENGE_RESPONSE) f = oldResponse;
        return true;
    };
    CHECK(!w.authenticate());  // new challenge, old answer
    CHECK(w.tx->lastError() == ERR_WRONG_CHALLENGE);
}

static void test_auth_truncated_frame() {
    World w;
    w.tamper = [](Direction d, Bytes& f) {
        if (d == TX_TO_RX && f[0] == FRAME_CHALLENGE) f.pop_back();
        return true;
    };
    CHECK(!w.authenticate());
    CHECK(w.rx->lastError() == ERR_MALFORMED);
}

static void test_auth_retry_after_failure() {
    World w;
    bool breakIt = true;
    w.tamper = [&](Direction d, Bytes& f) {
        if (breakIt && d == TX_TO_RX && f[0] == FRAME_CHALLENGE) f.back() ^= 1;
        return true;
    };
    CHECK(!w.authenticate());
    breakIt = false;
    CHECK(w.authenticate());
}

// ---------------- Fig. 4: private key exchange ----------------

static void test_key_exchange_happy_path() {
    World w;
    CHECK(w.authenticate());
    size_t before = w.sent.size();
    CHECK(w.tx->startKeyExchange());
    w.pump();
    CHECK(w.tx->state() == Transmitter::KEY_CONFIRMED);
    CHECK(w.rx->state() == Receiver::KEY_CONFIRMED);
    CHECK(w.tx->hasReceiverKey());
    CHECK(std::memcmp(w.tx->receiverKey(), w.rxKeys.kr, KEY_LEN) == 0);
    CHECK(w.rx->ackCount() == 1);
    // Message order from Fig. 4.
    CHECK(w.sent.size() - before == 5);
    CHECK(w.sent[before + 0].second == Bytes({FRAME_AUTH_CODE, 0xBD, 0xEF}));
    CHECK(w.sent[before + 1].first == RX_TO_TX && w.sent[before + 1].second == Bytes({FRAME_AUTH_CODE, 0xBD, 0xEF}));
    CHECK(w.sent[before + 2].first == RX_TO_TX && w.sent[before + 2].second[0] == FRAME_KEY_OFFER);
    CHECK(w.sent[before + 3].first == TX_TO_RX && w.sent[before + 3].second[0] == FRAME_KEY_RETURN);
    CHECK(w.sent[before + 4].first == RX_TO_TX && w.sent[before + 4].second[0] == FRAME_ACK);
    // Kr never travels in plain text.
    for (size_t i = before; i < w.sent.size(); i++) {
        const Bytes& f = w.sent[i].second;
        CHECK(std::search(f.begin(), f.end(), w.rxKeys.kr, w.rxKeys.kr + KEY_LEN) == f.end());
    }
}

static void test_key_exchange_before_authentication() {
    World w;
    CHECK(!w.tx->startKeyExchange());
    CHECK(w.tx->lastError() == ERR_NOT_AUTHENTICATED);
    // Someone sends the key-exchange code directly to an unauthenticated RX.
    uint8_t f[3];
    buildAuthCodeFrame(f, AUTH_CODE_KEY_EXCHANGE);
    CHECK(w.rx->handleFrame(f, 3) == RESULT_REJECTED);
    CHECK(w.count(RX_TO_TX, FRAME_KEY_OFFER) == 0);
}

static void test_key_offer_corrupted_tag() {
    World w;
    CHECK(w.authenticate());
    w.tamper = [](Direction d, Bytes& f) {
        if (d == RX_TO_TX && f[0] == FRAME_KEY_OFFER) f.back() ^= 0x10;
        return true;
    };
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(w.tx->lastError() == ERR_BAD_TAG);
    CHECK(w.count(TX_TO_RX, FRAME_KEY_RETURN) == 0);  // TX did not continue
    CHECK(!w.tx->hasReceiverKey());
    CHECK(noAckSent(w));
}

static void test_key_offer_wrong_ktx() {
    World w(0x11, /*txKtx=*/0x77, 0x11, 0x22, 0x33);
    CHECK(w.authenticate());
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.tx->lastError() == ERR_BAD_TAG);
    CHECK(w.count(TX_TO_RX, FRAME_KEY_RETURN) == 0);
    CHECK(noAckSent(w));
    CHECK(!w.rx->keyConfirmed());
}

static void test_key_return_corrupted_tag_no_ack() {
    World w;
    CHECK(w.authenticate());
    w.tamper = [](Direction d, Bytes& f) {
        if (d == TX_TO_RX && f[0] == FRAME_KEY_RETURN) f.back() ^= 0x01;
        return true;
    };
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.rx->state() == Receiver::FAILED);
    CHECK(w.rx->lastError() == ERR_BAD_TAG);
    CHECK(w.rx->ackCount() == 0);
    CHECK(noAckSent(w));
    CHECK(w.count(RX_TO_TX, FRAME_NACK) == 1);
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(w.tx->lastError() == ERR_PEER_NACK);
    CHECK(!w.tx->hasReceiverKey());
}

static void test_key_return_wrong_kr_no_ack() {
    // Valid tag, but the returned key is not the receiver's Kr.
    World w;
    CHECK(w.authenticate());
    w.tamper = [&](Direction d, Bytes& f) {
        if (d == TX_TO_RX && f[0] == FRAME_KEY_RETURN) {
            uint8_t wrongKr[KEY_LEN];
            fillKey(wrongKr, 0x44);
            uint8_t binding[CHALLENGE_LEN];
            // The session binding is the challenge; take it from the first CHALLENGE.
            uint8_t ch[CHALLENGE_LEN];
            openFrame(w.ae, w.txKeys.k1, FRAME_CHALLENGE, AUTH_CODE_AUTHENTICATION, nullptr,
                      w.sent[1].second.data(), w.sent[1].second.size(), ch, CHALLENGE_LEN);
            std::memcpy(binding, ch, CHALLENGE_LEN);
            f = w.seal(FRAME_KEY_RETURN, AUTH_CODE_KEY_EXCHANGE, binding, wrongKr, KEY_LEN,
                       w.txKeys.k1);
        }
        return true;
    };
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.rx->lastError() == ERR_KEY_MISMATCH);
    CHECK(noAckSent(w));
    CHECK(!w.rx->keyConfirmed());
    CHECK(!w.tx->hasReceiverKey());
}

static void test_key_return_wrong_k1_no_ack() {
    // E(Kr, K1) is made with a different K1: the tag must fail.
    World w;
    CHECK(w.authenticate());
    w.tamper = [&](Direction d, Bytes& f) {
        if (d == TX_TO_RX && f[0] == FRAME_KEY_RETURN) {
            uint8_t k[KEY_LEN];
            fillKey(k, 0x55);  // wrong K1
            uint8_t kr[KEY_LEN];
            std::memcpy(kr, w.rxKeys.kr, KEY_LEN);
            f = w.seal(FRAME_KEY_RETURN, AUTH_CODE_KEY_EXCHANGE, nullptr, kr, KEY_LEN, k);
        }
        return true;
    };
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.rx->lastError() == ERR_BAD_TAG);
    CHECK(noAckSent(w));
}

static void test_key_return_before_offer() {
    World w;
    CHECK(w.authenticate());
    uint8_t kr[KEY_LEN];
    std::memcpy(kr, w.rxKeys.kr, KEY_LEN);
    Bytes f = w.seal(FRAME_KEY_RETURN, AUTH_CODE_KEY_EXCHANGE, nullptr, kr, KEY_LEN, w.txKeys.k1);
    CHECK(w.rx->handleFrame(f.data(), f.size()) == RESULT_REJECTED);
    CHECK(w.rx->lastError() == ERR_WRONG_ORDER);
    CHECK(noAckSent(w));
    CHECK(!w.rx->keyConfirmed());
}

static void test_ack_too_early() {
    // An ACK while TX still waits for the key offer must not finish the exchange.
    World w;
    CHECK(w.authenticate());
    w.tx->startKeyExchange();
    w.link.clear();
    uint8_t echo[3];
    buildAuthCodeFrame(echo, AUTH_CODE_KEY_EXCHANGE);
    CHECK(w.tx->handleFrame(echo, 3) == RESULT_ACCEPTED);
    uint8_t junk[ACK_ECHO_LEN] = {0, 0, 0, 0};
    Bytes ack = w.seal(FRAME_ACK, AUTH_CODE_KEY_EXCHANGE, nullptr, junk, ACK_ECHO_LEN, w.txKeys.k1);
    CHECK(w.tx->handleFrame(ack.data(), ack.size()) == RESULT_REJECTED);
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(w.tx->lastError() == ERR_WRONG_ORDER);
    CHECK(!w.tx->hasReceiverKey());
}

static void test_forged_ack() {
    World w;
    CHECK(w.authenticate());
    w.tamper = [](Direction d, Bytes& f) {
        if (d == RX_TO_TX && f[0] == FRAME_ACK) f.back() ^= 0x01;
        return true;
    };
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(w.tx->lastError() == ERR_BAD_ACK);
    CHECK(!w.tx->hasReceiverKey());
}

static void test_replayed_ack_from_old_exchange() {
    World w;
    CHECK(w.authenticate());
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.tx->hasReceiverKey());
    Bytes oldAck = w.sent.back().second;
    CHECK(oldAck[0] == FRAME_ACK);
    // Second exchange in the same session: drop the real ACK, replay the old one.
    w.tamper = [&](Direction d, Bytes& f) {
        if (d == RX_TO_TX && f[0] == FRAME_ACK) f = oldAck;
        return true;
    };
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.tx->lastError() == ERR_BAD_ACK);
    CHECK(!w.tx->hasReceiverKey());
}

static void test_replayed_key_offer_new_session() {
    World w;
    CHECK(w.authenticate());
    w.tx->startKeyExchange();
    w.pump();
    Bytes oldOffer;
    for (auto& p : w.sent)
        if (p.second[0] == FRAME_KEY_OFFER) oldOffer = p.second;
    CHECK(w.authenticate());  // new session, new challenge
    w.tamper = [&](Direction d, Bytes& f) {
        if (d == RX_TO_TX && f[0] == FRAME_KEY_OFFER) f = oldOffer;
        return true;
    };
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.tx->lastError() == ERR_BAD_TAG);
}

static void test_wrong_key_exchange_code() {
    World w;
    CHECK(w.authenticate());
    w.tamper = [](Direction d, Bytes& f) {
        if (d == TX_TO_RX && f[0] == FRAME_AUTH_CODE) f[2] = 0xEE;  // 1011110111101110
        return true;
    };
    w.tx->startKeyExchange();
    w.pump();
    CHECK(w.count(RX_TO_TX, FRAME_KEY_OFFER) == 0);
    CHECK(w.tx->state() == Transmitter::FAILED);
    CHECK(!w.rx->keyConfirmed());
}

// ---------------- other checks ----------------

static void test_data_exchange_frames_are_ignored() {
    World w;
    CHECK(w.authenticate());
    uint8_t f[3];
    buildAuthCodeFrame(f, AUTH_CODE_DATA_EXCHANGE);  // Fig. 3 belongs to another task
    CHECK(w.rx->handleFrame(f, 3) == RESULT_IGNORED);
    CHECK(w.tx->handleFrame(f, 3) == RESULT_IGNORED);
    uint8_t other[2] = {0x42, 0x00};
    CHECK(w.rx->handleFrame(other, 2) == RESULT_IGNORED);
    CHECK(w.rx->isAuthenticated());
    CHECK(w.tx->isAuthenticated());
    CHECK(w.count(RX_TO_TX, FRAME_NACK) == 0);
}

static void test_stray_frames_do_not_change_success_state() {
    World w;
    CHECK(w.authenticate());
    Bytes resp = w.sent[3].second;
    CHECK(w.tx->handleFrame(resp.data(), resp.size()) == RESULT_REJECTED);
    CHECK(w.tx->state() == Transmitter::AUTHENTICATED);
}

static void test_runner_on_simulated_link() {
    // Same blocking helpers the board uses; RX runs inside receive().
    World w;
    w.link.txRadio.beforeReceive = [&]() {
        auto& q = w.link.queue(TX_TO_RX);
        while (!q.empty()) {
            Bytes f = q.front();
            q.pop_front();
            w.rx->handleFrame(f.data(), f.size());
        }
    };
    CHECK(runAuthentication(*w.tx, w.link.txRadio, 100));
    CHECK(runKeyExchange(*w.tx, w.link.txRadio, 100));
    CHECK(w.rx->keyConfirmed());
    // No answer at all -> timeout -> FAILED.
    World silent;
    CHECK(!runAuthentication(*silent.tx, silent.link.txRadio, 100));
    CHECK(silent.tx->state() == Transmitter::FAILED);
    CHECK(silent.tx->lastError() == ERR_RADIO);
}

static void test_fake_ae_rejects_changes() {
    FakeAuthenticatedCipher ae;
    uint8_t key[16], key2[16], nonce[12] = {0}, ad[3] = {1, 2, 3};
    fillKey(key, 1);
    fillKey(key2, 2);
    uint8_t pt[8] = {1, 2, 3, 4, 5, 6, 7, 8}, ct[8], tag[8], out[8];
    CHECK(ae.encrypt(key, nonce, ad, 3, pt, 8, ct, tag));
    CHECK(std::memcmp(ct, pt, 8) != 0);
    CHECK(ae.decrypt(key, nonce, ad, 3, ct, 8, tag, out) && std::memcmp(out, pt, 8) == 0);
    CHECK(!ae.decrypt(key2, nonce, ad, 3, ct, 8, tag, out));
    tag[0] ^= 1;
    CHECK(!ae.decrypt(key, nonce, ad, 3, ct, 8, tag, out));
    tag[0] ^= 1;
    ct[3] ^= 1;
    CHECK(!ae.decrypt(key, nonce, ad, 3, ct, 8, tag, out));
    ct[3] ^= 1;
    ad[0] ^= 1;
    CHECK(!ae.decrypt(key, nonce, ad, 3, ct, 8, tag, out));
    ad[0] ^= 1;
    nonce[11] ^= 1;
    CHECK(!ae.decrypt(key, nonce, ad, 3, ct, 8, tag, out));
}

int main() {
    struct T {
        const char* name;
        void (*fn)();
    } tests[] = {
        {"Fig2: correct authentication flow", test_auth_happy_path},
        {"Fig2: wrong challenge is rejected", test_auth_wrong_challenge},
        {"Fig2: corrupted tag on challenge is rejected", test_auth_corrupted_tag_on_challenge},
        {"Fig2: corrupted ciphertext on challenge is rejected", test_auth_corrupted_ciphertext_on_challenge},
        {"Fig2: corrupted tag on response is rejected", test_auth_corrupted_tag_on_response},
        {"Fig2: wrong key K1 is rejected", test_auth_wrong_k1},
        {"Fig2: wrong authorization code is rejected", test_auth_wrong_authorization_code},
        {"Fig2: wrong code in receiver copy is rejected", test_auth_wrong_code_in_echo},
        {"Fig2: challenge without authorization code (order)", test_auth_challenge_without_auth_code},
        {"Fig2: challenge before authorization code (order)", test_auth_tx_frames_swapped},
        {"Fig2: response before code copy (order)", test_auth_response_before_echo},
        {"Fig2: replayed old response is rejected", test_auth_replayed_old_response},
        {"Fig2: truncated frame is rejected", test_auth_truncated_frame},
        {"Fig2: retry works after a failure", test_auth_retry_after_failure},
        {"Fig4: correct key exchange flow + ACK", test_key_exchange_happy_path},
        {"Fig4: key exchange before authentication is refused", test_key_exchange_before_authentication},
        {"Fig4: corrupted tag on E(Kr,KTx) is rejected", test_key_offer_corrupted_tag},
        {"Fig4: wrong key KTx is rejected", test_key_offer_wrong_ktx},
        {"Fig4: corrupted tag on E(Kr,K1) -> no ACK", test_key_return_corrupted_tag_no_ack},
        {"Fig4: wrong Kr returned -> no ACK", test_key_return_wrong_kr_no_ack},
        {"Fig4: E(Kr,K1) made with wrong K1 -> no ACK", test_key_return_wrong_k1_no_ack},
        {"Fig4: E(Kr,K1) before key offer (order) -> no ACK", test_key_return_before_offer},
        {"Fig4: ACK too early (order) is rejected", test_ack_too_early},
        {"Fig4: forged ACK is rejected", test_forged_ack},
        {"Fig4: replayed old ACK is rejected", test_replayed_ack_from_old_exchange},
        {"Fig4: replayed key offer in new session is rejected", test_replayed_key_offer_new_session},
        {"Fig4: wrong key-exchange authorization code", test_wrong_key_exchange_code},
        {"Other: Fig3 data frames are ignored by Task 2", test_data_exchange_frames_are_ignored},
        {"Other: stray frames do not change success state", test_stray_frames_do_not_change_success_state},
        {"Other: board helpers (runAuthentication/runKeyExchange, timeout)", test_runner_on_simulated_link},
        {"Other: fake AE detects changes (test helper)", test_fake_ae_rejects_changes},
    };
    int n = (int)(sizeof(tests) / sizeof(tests[0]));
    for (int i = 0; i < n; i++) {
        g_testOk = true;
        tests[i].fn();
        std::printf("[%s] %s\n", g_testOk ? "PASS" : "FAIL", tests[i].name);
        if (!g_testOk) g_failed++;
    }
    std::printf("\n%d/%d tests passed (%d checks)\n", n - g_failed, n, g_checks);
    return g_failed == 0 ? 0 : 1;
}
