#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace aes128 {

using Block = std::array<uint8_t, 16>;
using RoundKeys = std::array<Block, 11>;
using GenericRoundKeys = std::vector<Block>;

uint8_t xtime(uint8_t a);
uint8_t gf_mul(uint8_t a, uint8_t b);
RoundKeys key_expansion(const Block& key);
GenericRoundKeys key_expansion(const std::vector<uint8_t>& key);
Block encrypt_block(const Block& plaintext, const RoundKeys& round_keys, bool verbose = false);
Block encrypt_block(const Block& plaintext, const GenericRoundKeys& round_keys, bool verbose = false);
Block encrypt_block(const Block& plaintext, const Block& key, bool verbose = false);
Block encrypt_block(const Block& plaintext, const std::vector<uint8_t>& key, bool verbose = false);

} 

// namespace aes128
