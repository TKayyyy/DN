#include "aes128.h"
#include "encoding.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>

template <size_t N>
std::array<uint8_t, N> arr(const std::string& hex) {
    auto v = encoding::from_hex(hex);
    if (v.size() != N) throw std::runtime_error("bad test vector length");
    std::array<uint8_t, N> out{};
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

int main() {
    try {
        auto key = arr<16>("000102030405060708090a0b0c0d0e0f");
        auto pt = arr<16>("00112233445566778899aabbccddeeff");
        auto expected = arr<16>("69c4e0d86a7b0430d8cdb78070b4c55a");
        auto got = aes128::encrypt_block(pt, key);
        if (got != expected) throw std::runtime_error("FIPS-197 AES-128 block vector failed");
        std::cout << "[PASS] AES-128 core\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] " << ex.what() << "\n";
        return 1;
    }
}
