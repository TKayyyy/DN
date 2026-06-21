#include "aes_ctr.h"

#include <fstream>
#include <stdexcept>
#include <vector>

namespace aes_ctr {

AesCtr::AesCtr(const aes128::Block& key, const aes128::Block& iv, bool verbose)
    : round_keys_(aes128::key_expansion(std::vector<uint8_t>(key.begin(), key.end()))), counter_(iv), verbose_(verbose) {}

AesCtr::AesCtr(const std::vector<uint8_t>& key, const aes128::Block& iv, bool verbose)
    : round_keys_(aes128::key_expansion(key)), counter_(iv), verbose_(verbose) {}

void AesCtr::increment_counter() {
    // NIST SP 800-38A standard counter: increment big-endian 128-bit integer.
    // counter[15] is the least significant byte; carry propagates to counter[0].
    for (int i = 15; i >= 0; --i) {
        ++counter_[static_cast<size_t>(i)];
        if (counter_[static_cast<size_t>(i)] != 0) return;
    }
    throw std::overflow_error("CTR counter overflow");
}

void AesCtr::generate_keystream() {
    keystream_ = aes128::encrypt_block(counter_, round_keys_, verbose_);
    keystream_pos_ = 0;
    increment_counter();
}

void AesCtr::process(const uint8_t* in, uint8_t* out, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        if (keystream_pos_ == 16) generate_keystream();
        out[i] = static_cast<uint8_t>(in[i] ^ keystream_[keystream_pos_++]);
    }
}

void process_file(const std::string& in_path, const std::string& out_path, AesCtr& cipher) {
    constexpr size_t CHUNK_SIZE = 64 * 1024;
    std::ifstream in(in_path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open input file: " + in_path);
    std::ofstream out(out_path, std::ios::binary);
    if (!out) throw std::runtime_error("cannot open output file: " + out_path);

    std::vector<uint8_t> input(CHUNK_SIZE);
    std::vector<uint8_t> output(CHUNK_SIZE);
    while (in) {
        in.read(reinterpret_cast<char*>(input.data()), static_cast<std::streamsize>(input.size()));
        const auto got = static_cast<size_t>(in.gcount());
        if (got == 0) break;
        cipher.process(input.data(), output.data(), got);
        out.write(reinterpret_cast<const char*>(output.data()), static_cast<std::streamsize>(got));
    }
}

} // namespace aes_ctr
