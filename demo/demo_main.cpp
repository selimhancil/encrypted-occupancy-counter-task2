// PC demo: the transmitter board and the receiver board run in one program.
// The radio is an in-memory link and the AE engine is the FAKE one, so this
// shows only the Task 2 protocol logic.
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "fake_ae.h"
#include "sim_link.h"
#include "task2/runner.h"

using namespace task2;

static std::string bits16(uint16_t v) {
    std::string s;
    for (int i = 15; i >= 0; i--) s += ((v >> i) & 1) ? '1' : '0';
    return s;
}

static void printFrame(Direction d, const Bytes& f) {
    std::printf("    %s  %-18s ", d == TX_TO_RX ? "TX -> RX" : "RX -> TX", frameName(f[0]));
    for (size_t i = 0; i < f.size() && i < 12; i++) std::printf("%02X ", f[i]);
    if (f.size() > 12) std::printf(".. (%u bytes)", (unsigned)f.size());
    if (f[0] == FRAME_AUTH_CODE && f.size() == 3)
        std::printf(" code=%s", bits16((uint16_t)((f[1] << 8) | f[2])).c_str());
    if (f[0] == FRAME_NACK && f.size() == 2)
        std::printf(" reason: %s", errorName((ErrorCode)f[1]));
    std::printf("\n");
}

struct Board {
    SimLink link;
    FakeAuthenticatedCipher ae;
    PcRandom rngTx{2026};
    PcRandom rngRx{6};
    TransmitterKeys txKeys;
    ReceiverKeys rxKeys;
    Transmitter* tx;
    Receiver* rx;
    std::function<bool(Direction, Bytes&)> tamper;
    std::string tamperNote;
    std::vector<Bytes> changed;  // frames modified by the "attacker"
    Bytes challengeFrame;        // first CHALLENGE seen on air

    Board(uint8_t rxK1 = 0x11, uint8_t txKtx = 0x22) {
        std::memset(txKeys.k1, 0x11, KEY_LEN);
        std::memset(txKeys.kTx, txKtx, KEY_LEN);
        std::memset(rxKeys.k1, rxK1, KEY_LEN);
        std::memset(rxKeys.kTx, 0x22, KEY_LEN);
        for (size_t i = 0; i < KEY_LEN; i++) rxKeys.kr[i] = (uint8_t)(0xC0 + i);
        tx = new Transmitter(link.txRadio, ae, rngTx, txKeys);
        rx = new Receiver(link.rxRadio, ae, rngRx, rxKeys);
        link.onSend = [this](Direction d, Bytes& f) {
            if (d == TX_TO_RX && f[0] == FRAME_CHALLENGE && challengeFrame.empty())
                challengeFrame = f;
            if (tamper) {
                Bytes before = f;
                bool keep = tamper(d, f);
                if (!keep) {
                    std::printf("    !! attacker dropped a frame: %s\n", tamperNote.c_str());
                    return false;
                }
                if (before != f) changed.push_back(f);
            }
            return true;
        };
        link.onDeliver = [this](Direction d, const Bytes& f) {
            printFrame(d, f);
            for (size_t i = 0; i < changed.size(); i++)
                if (changed[i] == f) std::printf("              ^^ changed by attacker: %s\n", tamperNote.c_str());
        };
    }
    ~Board() {
        delete tx;
        delete rx;
    }
    void pump() { link.pump(*tx, *rx); }
    void states(const char* when) {
        std::printf("    [%s] TX=%s  RX=%s\n", when, Transmitter::stateName(tx->state()),
                    Receiver::stateName(rx->state()));
    }
    void runAuth() {
        std::printf("  Fig. 2 Authentication:\n");
        tx->startAuthentication();
        pump();
        states("after Fig. 2");
    }
    void runKey() {
        std::printf("  Fig. 4 Private key exchange:\n");
        if (!tx->startKeyExchange()) {
            std::printf("    TX refuses to start: %s\n", errorName(tx->lastError()));
            return;
        }
        pump();
        states("after Fig. 4");
    }
    void errors() {
        if (tx->lastError() != ERR_NONE) std::printf("    TX error: %s\n", errorName(tx->lastError()));
        if (rx->lastError() != ERR_NONE) std::printf("    RX error: %s\n", errorName(rx->lastError()));
    }
};

static int g_ok = 0, g_total = 0;

static void verdict(bool ok, const char* expected) {
    g_total++;
    if (ok) g_ok++;
    std::printf("  RESULT: %s  (expected: %s)\n\n", ok ? "PASS" : "FAIL", expected);
}

static void header(int n, const char* title) {
    std::printf("------------------------------------------------------------------\n");
    std::printf("Scenario %d: %s\n", n, title);
    std::printf("------------------------------------------------------------------\n");
}

int main() {
    std::printf("==================================================================\n");
    std::printf(" Task 2 demo - user authorization and key verification\n");
    std::printf(" TX and RX run on one computer. Radio = memory queue.\n");
    std::printf(" AE engine = FAKE test cipher (the real one comes from Task 4).\n");
    std::printf("==================================================================\n\n");

    {
        header(1, "Correct flow (Fig. 2 then Fig. 4)");
        Board b;
        b.runAuth();
        b.runKey();
        bool sameKey = b.tx->hasReceiverKey() &&
                       std::memcmp(b.tx->receiverKey(), b.rxKeys.kr, KEY_LEN) == 0;
        std::printf("    TX got Kr = ");
        if (b.tx->hasReceiverKey())
            for (size_t i = 0; i < KEY_LEN; i++) std::printf("%02X", b.tx->receiverKey()[i]);
        std::printf("  (same as RX Kr: %s), ACKs sent by RX: %u\n", sameKey ? "yes" : "no",
                    b.rx->ackCount());
        verdict(b.tx->state() == Transmitter::KEY_CONFIRMED &&
                    b.rx->state() == Receiver::KEY_CONFIRMED && sameKey && b.rx->ackCount() == 1,
                "both sides succeed, RX sends 1 ACK");
    }
    {
        header(2, "Wrong challenge returned by RX");
        Board b;
        b.tamperNote = "replaced the returned challenge (valid tag, wrong value)";
        b.tamper = [&](Direction d, Bytes& f) {
            if (d == RX_TO_TX && f[0] == FRAME_CHALLENGE_RESPONSE) {
                uint8_t other[CHALLENGE_LEN] = {1, 2, 3, 4, 5, 6, 7, 8}, nf[4] = {7, 7, 7, 7};
                uint8_t out[MAX_FRAME_LEN];
                size_t n = sealFrame(b.ae, b.txKeys.k1, FRAME_CHALLENGE_RESPONSE,
                                     AUTH_CODE_AUTHENTICATION, NULL, nf, other, CHALLENGE_LEN, out);
                f.assign(out, out + n);
            }
            return true;
        };
        b.runAuth();
        b.errors();
        verdict(!b.tx->isAuthenticated() && b.tx->lastError() == ERR_WRONG_CHALLENGE,
                "TX rejects: challenge does not match");
    }
    {
        header(3, "Corrupted authentication tag");
        Board b;
        b.tamperNote = "flipped one bit of the tag in CHALLENGE";
        b.tamper = [](Direction d, Bytes& f) {
            if (d == TX_TO_RX && f[0] == FRAME_CHALLENGE) f.back() ^= 0x01;
            return true;
        };
        b.runAuth();
        b.errors();
        verdict(!b.tx->isAuthenticated() && !b.rx->isAuthenticated() &&
                    b.rx->lastError() == ERR_BAD_TAG,
                "RX rejects the tag and sends NACK, nobody is authenticated");
    }
    {
        header(4, "Wrong key (RX has a different K1)");
        Board b(/*rxK1=*/0x99);
        b.runAuth();
        b.errors();
        verdict(!b.tx->isAuthenticated() && !b.rx->isAuthenticated(), "authentication fails");
    }
    {
        header(5, "Wrong key (TX has a different KTx) in key exchange");
        Board b(0x11, /*txKtx=*/0x77);
        b.runAuth();
        b.runKey();
        b.errors();
        verdict(b.tx->isAuthenticated() == false && !b.tx->hasReceiverKey() &&
                    b.rx->ackCount() == 0 && b.tx->lastError() == ERR_BAD_TAG,
                "TX rejects E(Kr,KTx), no Kr, no ACK");
    }
    {
        header(6, "Wrong authorization code (1010101010101011)");
        Board b;
        b.tamperNote = "changed authorization code to 1010101010101011";
        b.tamper = [](Direction d, Bytes& f) {
            if (d == TX_TO_RX && f[0] == FRAME_AUTH_CODE) f[2] = 0xAB;
            return true;
        };
        b.runAuth();
        b.errors();
        verdict(!b.tx->isAuthenticated() && !b.rx->isAuthenticated(),
                "RX ignores the challenge, nobody is authenticated");
    }
    {
        header(7, "Wrong message order (CHALLENGE before authorization code)");
        Board b;
        std::printf("  Fig. 2 Authentication (TX frames swapped on air):\n");
        b.tx->startAuthentication();
        auto& q = b.link.queue(TX_TO_RX);
        std::swap(q[0], q[1]);
        b.pump();
        b.states("after Fig. 2");
        b.errors();
        verdict(!b.tx->isAuthenticated() && !b.rx->isAuthenticated(),
                "out-of-order frames never give success");
    }
    {
        header(8, "Verification fails at RX -> no ACK (TX returns a wrong Kr)");
        Board b;
        b.runAuth();
        b.tamperNote = "E(Kr,K1) now carries a different key (with a valid tag)";
        b.tamper = [&](Direction d, Bytes& f) {
            if (d == TX_TO_RX && f[0] == FRAME_KEY_RETURN) {
                // The attacker here knows K1 and the session, so the tag is valid,
                // but the key inside is not the receiver's Kr.
                uint8_t binding[CHALLENGE_LEN], wrongKr[KEY_LEN], nf[4] = {5, 5, 5, 5};
                openFrame(b.ae, b.txKeys.k1, FRAME_CHALLENGE, AUTH_CODE_AUTHENTICATION, NULL,
                          b.challengeFrame.data(), b.challengeFrame.size(), binding, CHALLENGE_LEN);
                std::memset(wrongKr, 0x44, KEY_LEN);
                uint8_t out[MAX_FRAME_LEN];
                size_t n = sealFrame(b.ae, b.txKeys.k1, FRAME_KEY_RETURN, AUTH_CODE_KEY_EXCHANGE,
                                     binding, nf, wrongKr, KEY_LEN, out);
                f.assign(out, out + n);
            }
            return true;
        };
        b.runKey();
        b.errors();
        std::printf("    ACKs sent by RX: %u\n", b.rx->ackCount());
        verdict(b.rx->ackCount() == 0 && !b.rx->keyConfirmed() && !b.tx->hasReceiverKey() &&
                    b.rx->lastError() == ERR_KEY_MISMATCH,
                "RX finds Kr mismatch, sends NACK, never ACK; TX does not keep Kr");
    }
    {
        header(9, "Verification fails at RX -> no ACK (corrupted tag on E(Kr,K1))");
        Board b;
        b.runAuth();
        b.tamperNote = "flipped one bit of the tag in KEY_RETURN";
        b.tamper = [](Direction d, Bytes& f) {
            if (d == TX_TO_RX && f[0] == FRAME_KEY_RETURN) f.back() ^= 0x01;
            return true;
        };
        b.runKey();
        b.errors();
        std::printf("    ACKs sent by RX: %u\n", b.rx->ackCount());
        verdict(b.rx->ackCount() == 0 && !b.rx->keyConfirmed() && !b.tx->hasReceiverKey(),
                "RX rejects the tag, sends NACK, never ACK");
    }

    std::printf("==================================================================\n");
    std::printf(" SUMMARY: %d/%d scenarios behaved as expected -> %s\n", g_ok, g_total,
                g_ok == g_total ? "ALL PASS" : "SOME FAILED");
    std::printf("==================================================================\n");
    return g_ok == g_total ? 0 : 1;
}
