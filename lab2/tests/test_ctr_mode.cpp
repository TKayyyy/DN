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
        auto key = arr<16>("2b7e151628aed2a6abf7158809cf4f3c");
        auto iv = arr<16>("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        auto pt = encoding::from_hex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef"
            "f69f2445df4f9b17ad2b417be66c3710");
        auto expected = encoding::from_hex(
            "874d6191b620e3261bef6864990db6ce"
            "9806f66b7970fdff8617187bb9fffdff"
            "5ae4df3edbd5d35e5b4f09020db03eab"
            "1e031dda2fbe03d1792170a0f3009cee");
        std::vector<uint8_t> got(pt.size());
        aes_ctr::AesCtr ctr(key, iv);
        ctr.process(pt.data(), got.data(), pt.size());
        if (got != expected) throw std::runtime_error("NIST CTR vector failed");
        std::vector<uint8_t> recovered(pt.size());
        aes_ctr::AesCtr ctr2(key, iv);
        ctr2.process(got.data(), recovered.data(), got.size());
        if (recovered != pt) throw std::runtime_error("CTR decrypt round-trip failed");
        std::cout << "[PASS] AES-128-CTR\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "[FAIL] " << ex.what() << "\n";
        return 1;
    }
}
