#include "iv_manager.h"

#include <cryptopp/osrng.h>

#include <stdexcept>

namespace iv_manager {

std::vector<uint8_t> generateIv(aes_tool::Mode mode) {
    if (!aes_tool::needsIv(mode)) return {};
    size_t len = aes_tool::expectedIvLen(mode);
    if (mode == aes_tool::Mode::CCM) len = 12;
    std::vector<uint8_t> iv(len);
    CryptoPP::AutoSeededRandomPool rng;
    rng.GenerateBlock(iv.data(), iv.size());
    return iv;
}

void validateIv(aes_tool::Mode mode, const std::vector<uint8_t>& iv) {
    if (!aes_tool::needsIv(mode)) return;
    if (mode == aes_tool::Mode::CCM) {
        if (iv.size() < 7 || iv.size() > 13) throw std::invalid_argument("CCM nonce must be 7..13 bytes");
        return;
    }
    const size_t expected = aes_tool::expectedIvLen(mode);
    if (iv.size() != expected) {
        throw std::invalid_argument("invalid IV/nonce length for " + aes_tool::modeName(mode));
    }
}

} // namespace iv_manager
