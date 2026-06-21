#include "aes_tool.h"
#include "iv_manager.h"
#include "misuse_guard.h"

#include <iostream>
#include <cstdio>
#include <stdexcept>
#include <vector>

static void require(bool ok, const char* msg) {
    if (!ok) throw std::runtime_error(msg);
}

int main() {
    try {
        std::vector<uint8_t> key(32, 0x11);
        std::vector<uint8_t> wrongKey(32, 0x22);
        std::vector<uint8_t> iv(12, 0x33);
        std::vector<uint8_t> msg = {'h','e','l','l','o'};
        std::vector<uint8_t> aad = {'a','a','d'};

        auto enc = aes_tool::encrypt(aes_tool::Mode::GCM, key, iv, msg, aad);
        auto dec = aes_tool::decrypt(aes_tool::Mode::GCM, key, iv, enc.data, aad, enc.tag);
        require(dec == msg, "GCM valid decrypt failed");

        bool wrongKeyFailed = false;
        try { (void)aes_tool::decrypt(aes_tool::Mode::GCM, wrongKey, iv, enc.data, aad, enc.tag); }
        catch (...) { wrongKeyFailed = true; }
        require(wrongKeyFailed, "wrong key did not fail");

        auto badTag = enc.tag;
        badTag[0] ^= 1;
        bool tagFailed = false;
        try { (void)aes_tool::decrypt(aes_tool::Mode::GCM, key, iv, enc.data, aad, badTag); }
        catch (...) { tagFailed = true; }
        require(tagFailed, "bad tag did not fail");

        bool ivLenFailed = false;
        try { iv_manager::validateIv(aes_tool::Mode::GCM, std::vector<uint8_t>(16)); }
        catch (...) { ivLenFailed = true; }
        require(ivLenFailed, "wrong IV length accepted");

        bool ecbFailed = false;
        try { misuse_guard::checkEcbAllowed(20 * 1024, false); }
        catch (...) { ecbFailed = true; }
        require(ecbFailed, "large ECB input accepted");
        std::cout << "[PASS] AEAD fail closed\n";

        std::vector<uint8_t> ctrIv(16, 0x44);
        auto ctrEnc = aes_tool::encrypt(aes_tool::Mode::CTR, key, ctrIv, msg, {});
        ctrEnc.data[0] ^= 1;
        auto ctrTampered = aes_tool::decrypt(aes_tool::Mode::CTR, key, ctrIv, ctrEnc.data, {}, {});
        require(ctrTampered != msg, "CTR tamper did not corrupt plaintext");

        std::remove("test_nonce_history.db");
        misuse_guard::checkAndRecordNonce(aes_tool::Mode::CTR, key, ctrIv, "test_nonce_history.db");
        bool nonceReuseFailed = false;
        try { misuse_guard::checkAndRecordNonce(aes_tool::Mode::CTR, key, ctrIv, "test_nonce_history.db"); }
        catch (...) { nonceReuseFailed = true; }
        require(nonceReuseFailed, "nonce reuse accepted");
        std::remove("test_nonce_history.db");
        std::cout << "[PASS] CTR tamper and nonce reuse\n";

        std::cout << "[PASS] negative tests\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] " << ex.what() << "\n";
        return 1;
    }
}
