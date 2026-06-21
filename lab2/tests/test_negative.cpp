#include "aes_ctr.h"
#include "encoding.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>

template <size_t N>
std::array<uint8_t, N> arr(const std::string& hex) {
    auto v = encoding::from_hex(hex);
    if (v.size() != N) throw std::runtime_error("bad vector length");
    std::array<uint8_t, N> out{};
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

int main() {
    try {
        auto key = arr<16>("000102030405060708090a0b0c0d0e0f");
        auto wrongKey = arr<16>("101112131415161718191a1b1c1d1e1f");
        auto iv = arr<16>("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        auto wrongIv = arr<16>("00000000000000000000000000000001");
        std::vector<uint8_t> msg = {'C','T','R',' ','h','a','s',' ','n','o',' ','M','A','C','!'};

        std::vector<uint8_t> ct(msg.size()), rec(msg.size()), bad(msg.size());
        aes_ctr::AesCtr enc(key, iv);
        enc.process(msg.data(), ct.data(), msg.size());

        aes_ctr::AesCtr decWrongKey(wrongKey, iv);
        decWrongKey.process(ct.data(), rec.data(), ct.size());
        if (rec == msg) throw std::runtime_error("wrong key recovered plaintext");

        aes_ctr::AesCtr decWrongIv(key, wrongIv);
        decWrongIv.process(ct.data(), bad.data(), ct.size());
        if (bad == msg) throw std::runtime_error("wrong IV recovered plaintext");

        auto tampered = ct;
        tampered[5] ^= 0x80;
        aes_ctr::AesCtr decTampered(key, iv);
        decTampered.process(tampered.data(), rec.data(), tampered.size());
        if (rec == msg) throw std::runtime_error("tampered ciphertext was not reflected in plaintext");
        std::cout << "[PASS] negative tests: CTR tampering is not authenticated\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] " << ex.what() << "\n";
        return 1;
    }
}
