#include "xts_demo.h"

#include "encoding.h"
#include "file_io.h"

#include <algorithm>
#include <cstddef>
#include <iostream>
#include <stdexcept>

namespace xts_demo {
namespace {

void gf_mul_alpha(aes128::Block& t) {
    uint8_t carry = 0;
    for (int i = 15; i >= 0; --i) {
        const uint8_t next = static_cast<uint8_t>(t[static_cast<size_t>(i)] >> 7);
        t[static_cast<size_t>(i)] = static_cast<uint8_t>((t[static_cast<size_t>(i)] << 1) | carry);
        carry = next;
    }
    if (carry) t[15] ^= 0x87;
}

aes128::Block xor_block(const aes128::Block& a, const aes128::Block& b) {
    aes128::Block out{};
    for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>(a[i] ^ b[i]);
    return out;
}

} // namespace

void process_file(const std::string& in_path,
                  const std::string& out_path,
                  const std::vector<uint8_t>& key,
                  const aes128::Block& tweak_seed,
                  bool verbose) {
    if (key.size() != 32 && key.size() != 48 && key.size() != 64) {
        throw std::runtime_error("xts-demo key must be 32, 48, or 64 bytes because XTS uses two AES keys");
    }
    const size_t half = key.size() / 2;
    const std::vector<uint8_t> data_key(key.begin(), key.begin() + static_cast<std::ptrdiff_t>(half));
    const std::vector<uint8_t> tweak_key(key.begin() + static_cast<std::ptrdiff_t>(half), key.end());

    const auto input = file_io::read_all(in_path);
    if (input.size() % 16 != 0) {
        throw std::runtime_error("xts-demo requires input length to be a multiple of 16 bytes");
    }
    std::vector<uint8_t> output(input.size());
    auto tweak = aes128::encrypt_block(tweak_seed, tweak_key);
    const auto round_keys = aes128::key_expansion(data_key);

    for (size_t off = 0; off < input.size(); off += 16) {
        aes128::Block block{};
        std::copy(input.begin() + static_cast<std::ptrdiff_t>(off),
                  input.begin() + static_cast<std::ptrdiff_t>(off + 16),
                  block.begin());
        const auto masked = xor_block(block, tweak);
        const auto enc = aes128::encrypt_block(masked, round_keys);
        const auto out_block = xor_block(enc, tweak);
        std::copy(out_block.begin(), out_block.end(), output.begin() + static_cast<std::ptrdiff_t>(off));
        if (verbose) {
            std::cerr << "xts-demo block " << (off / 16)
                      << " tweak=" << encoding::to_hex(tweak.data(), tweak.size()) << "\n";
        }
        gf_mul_alpha(tweak);
    }

    file_io::write_all(out_path, output);
}

} // namespace xts_demo
