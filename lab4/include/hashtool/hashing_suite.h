#pragma once
#include <string>
#include <vector>
#include <cstdint>

enum class HashAlgo {
    SHA224, SHA256, SHA384, SHA512,
    SHA3_224, SHA3_256, SHA3_384, SHA3_512,
    SHAKE128, SHAKE256
};

struct HashOptions {
    HashAlgo algo;
    size_t outlen = 32;   // dùng cho SHAKE
    bool stream_mode = false;
};

// Hash một buffer trong memory
std::vector<uint8_t> hash_buffer(
    const std::vector<uint8_t>& data,
    const HashOptions& opts
);

// Hash file theo stream (không load toàn bộ vào RAM)
std::vector<uint8_t> hash_file(
    const std::string& filepath,
    const HashOptions& opts
);

// Convert hex string
std::string to_hex(const std::vector<uint8_t>& data);
std::vector<uint8_t> from_hex(const std::string& hex);

HashAlgo parse_algo(const std::string& name);