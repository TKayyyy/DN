#include "aes128.h"

#include "encoding.h"

#include <array>
#include <iostream>
#include <stdexcept>

namespace aes128 {
namespace {

const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

const uint8_t RCON[15] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d};

using State = std::array<std::array<uint8_t, 4>, 4>;

State bytes_to_state(const Block& block) {
    State s{};
    for (int col = 0; col < 4; ++col)
        for (int row = 0; row < 4; ++row)
            s[row][col] = block[col * 4 + row];
    return s;
}

Block state_to_bytes(const State& s) {
    Block out{};
    for (int col = 0; col < 4; ++col)
        for (int row = 0; row < 4; ++row)
            out[col * 4 + row] = s[row][col];
    return out;
}

void sub_bytes(State& s) {
    for (auto& row : s) for (auto& b : row) b = SBOX[b];
}

void shift_rows(State& s) {
    for (int row = 1; row < 4; ++row) {
        auto old = s[row];
        for (int col = 0; col < 4; ++col) s[row][col] = old[(col + row) % 4];
    }
}

void mix_columns(State& s) {
    for (int c = 0; c < 4; ++c) {
        const uint8_t s0 = s[0][c], s1 = s[1][c], s2 = s[2][c], s3 = s[3][c];
        s[0][c] = static_cast<uint8_t>(gf_mul(0x02, s0) ^ gf_mul(0x03, s1) ^ s2 ^ s3);
        s[1][c] = static_cast<uint8_t>(s0 ^ gf_mul(0x02, s1) ^ gf_mul(0x03, s2) ^ s3);
        s[2][c] = static_cast<uint8_t>(s0 ^ s1 ^ gf_mul(0x02, s2) ^ gf_mul(0x03, s3));
        s[3][c] = static_cast<uint8_t>(gf_mul(0x03, s0) ^ s1 ^ s2 ^ gf_mul(0x02, s3));
    }
}

void add_round_key(State& s, const Block& rk) {
    for (int col = 0; col < 4; ++col)
        for (int row = 0; row < 4; ++row)
            s[row][col] ^= rk[col * 4 + row];
}

std::array<uint8_t, 4> rot_word(std::array<uint8_t, 4> w) {
    return {w[1], w[2], w[3], w[0]};
}

std::array<uint8_t, 4> sub_word(std::array<uint8_t, 4> w) {
    for (auto& b : w) b = SBOX[b];
    return w;
}

void print_state(const char* label, int round, const State& s) {
    const auto b = state_to_bytes(s);
    std::cerr << label << " round " << round << ": " << encoding::to_hex(b.data(), b.size()) << "\n";
}

} // namespace

uint8_t xtime(uint8_t a) {
    return static_cast<uint8_t>((a << 1) ^ ((a & 0x80) ? 0x1b : 0x00));
}

uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t result = 0;
    while (b) {
        if (b & 1) result ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return result;
}

RoundKeys key_expansion(const Block& key) {
    std::array<std::array<uint8_t, 4>, 44> w{};
    for (int i = 0; i < 4; ++i) {
        w[i] = {key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]};
    }
    for (int i = 4; i < 44; ++i) {
        auto temp = w[i - 1];
        if (i % 4 == 0) {
            temp = sub_word(rot_word(temp));
            temp[0] ^= RCON[i / 4];
        }
        for (int j = 0; j < 4; ++j) w[i][j] = static_cast<uint8_t>(w[i - 4][j] ^ temp[j]);
    }

    RoundKeys keys{};
    for (int round = 0; round < 11; ++round) {
        for (int word = 0; word < 4; ++word)
            for (int j = 0; j < 4; ++j)
                keys[round][word * 4 + j] = w[round * 4 + word][j];
    }
    return keys;
}

GenericRoundKeys key_expansion(const std::vector<uint8_t>& key) {
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        throw std::runtime_error("AES key must be 16, 24, or 32 bytes");
    }
    const int nk = static_cast<int>(key.size() / 4);
    const int nr = nk + 6;
    const int words = 4 * (nr + 1);
    std::vector<std::array<uint8_t, 4>> w(static_cast<size_t>(words));
    for (int i = 0; i < nk; ++i) {
        w[static_cast<size_t>(i)] = {key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]};
    }
    for (int i = nk; i < words; ++i) {
        auto temp = w[static_cast<size_t>(i - 1)];
        if (i % nk == 0) {
            temp = sub_word(rot_word(temp));
            temp[0] ^= RCON[i / nk];
        } else if (nk > 6 && i % nk == 4) {
            temp = sub_word(temp);
        }
        for (int j = 0; j < 4; ++j) {
            w[static_cast<size_t>(i)][static_cast<size_t>(j)] =
                static_cast<uint8_t>(w[static_cast<size_t>(i - nk)][static_cast<size_t>(j)] ^ temp[static_cast<size_t>(j)]);
        }
    }

    GenericRoundKeys keys(static_cast<size_t>(nr + 1));
    for (int round = 0; round <= nr; ++round) {
        for (int word = 0; word < 4; ++word) {
            for (int j = 0; j < 4; ++j) {
                keys[static_cast<size_t>(round)][static_cast<size_t>(word * 4 + j)] =
                    w[static_cast<size_t>(round * 4 + word)][static_cast<size_t>(j)];
            }
        }
    }
    return keys;
}

Block encrypt_block(const Block& plaintext, const RoundKeys& round_keys, bool verbose) {
    auto state = bytes_to_state(plaintext);
    add_round_key(state, round_keys[0]);
    if (verbose) print_state("after AddRoundKey", 0, state);
    for (int round = 1; round <= 9; ++round) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, round_keys[round]);
        if (verbose) print_state("after round", round, state);
    }
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, round_keys[10]);
    if (verbose) print_state("after final", 10, state);
    return state_to_bytes(state);
}

Block encrypt_block(const Block& plaintext, const GenericRoundKeys& round_keys, bool verbose) {
    if (round_keys.size() < 11) throw std::runtime_error("invalid AES round key schedule");
    auto state = bytes_to_state(plaintext);
    add_round_key(state, round_keys[0]);
    if (verbose) print_state("after AddRoundKey", 0, state);
    const int final_round = static_cast<int>(round_keys.size()) - 1;
    for (int round = 1; round < final_round; ++round) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, round_keys[static_cast<size_t>(round)]);
        if (verbose) print_state("after round", round, state);
    }
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, round_keys.back());
    if (verbose) print_state("after final", final_round, state);
    return state_to_bytes(state);
}

Block encrypt_block(const Block& plaintext, const Block& key, bool verbose) {
    return encrypt_block(plaintext, key_expansion(key), verbose);
}

Block encrypt_block(const Block& plaintext, const std::vector<uint8_t>& key, bool verbose) {
    return encrypt_block(plaintext, key_expansion(key), verbose);
}

} // namespace aes128
