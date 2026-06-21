#pragma once

#include "aes128.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aes_ctr {

class AesCtr {
public:
    AesCtr(const aes128::Block& key, const aes128::Block& iv, bool verbose = false);
    AesCtr(const std::vector<uint8_t>& key, const aes128::Block& iv, bool verbose = false);
    void process(const uint8_t* in, uint8_t* out, size_t length);

private:
    aes128::GenericRoundKeys round_keys_;
    aes128::Block counter_;
    aes128::Block keystream_{};
    size_t keystream_pos_ = 16;
    bool verbose_ = false;

    void increment_counter();
    void generate_keystream();
};

void process_file(const std::string& in_path, const std::string& out_path, AesCtr& cipher);

} // namespace aes_ctr
