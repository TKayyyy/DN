#pragma once

#include "aes_tool.h"

#include <cstdint>
#include <string>
#include <vector>

namespace sidecar {

struct Metadata {
    std::string alg;
    std::string mode;
    std::vector<uint8_t> iv;
    std::vector<uint8_t> aad;
    std::vector<uint8_t> tag;
    std::string encode = "raw";
};

bool save(const std::string& path, const Metadata& meta);
Metadata load(const std::string& path);
std::string defaultPathForCiphertext(const std::string& cipherPath);

} // namespace sidecar
