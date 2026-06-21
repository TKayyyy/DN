#include "hybrid.h"
#include "keymgmt.h"
#include "rsa_oaep.h"

#include <cassert>
#include <iostream>
#include <stdexcept>

template <typename Fn>
void expect_fail(Fn fn, const std::string& contains) {
    try {
        fn();
        assert(false && "expected failure");
    } catch (const std::exception& ex) {
        assert(std::string(ex.what()).find(contains) != std::string::npos);
    }
}

int main() {
    auto pair = keymgmt::generate_key_pair(3072);
    auto other = keymgmt::generate_key_pair(3072);

    std::vector<uint8_t> msg{'n', 'e', 'g'};
    auto ct = rsa_oaep::encrypt(msg, pair.public_key.get(), "ok");
    ct[5] ^= 1;
    expect_fail([&] { rsa_oaep::decrypt(ct, pair.private_key.get(), "ok"); }, "Decryption failed");

    auto ct2 = rsa_oaep::encrypt(msg, pair.public_key.get(), "ok");
    expect_fail([&] { rsa_oaep::decrypt(ct2, other.private_key.get(), "ok"); }, "Decryption failed");
    expect_fail([&] { rsa_oaep::decrypt(ct2, pair.private_key.get(), "wrong"); }, "Decryption failed");

    std::vector<uint8_t> big(4096, 0x11);
    auto env = hybrid::encrypt_to_bytes(big, pair.public_key.get());
    env.back() ^= 1;
    expect_fail([&] { hybrid::decrypt_from_bytes(env, pair.private_key.get()); }, "Authentication tag verification failed");

    std::vector<uint8_t> bad_header{2, 0, 0, 0, '{', '}'};
    expect_fail([&] { hybrid::decrypt_from_bytes(bad_header, pair.private_key.get()); }, "Missing required field");

    std::vector<uint8_t> empty;
    expect_fail([&] { hybrid::decrypt_from_bytes(empty, pair.private_key.get()); }, "Invalid input: empty file");

    expect_fail([&] { keymgmt::generate_key_pair(512); }, "Key size");

    std::cout << "[PASS] negative tests\n";
    return 0;
}
