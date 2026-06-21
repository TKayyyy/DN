#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace aes_tool {

constexpr size_t TAG_SIZE = 16;

enum class Mode { ECB, CBC, OFB, CFB, CTR, XTS, CCM, GCM };

struct Result {
    std::vector<uint8_t> data;
    std::vector<uint8_t> tag;
};

Mode parseMode(const std::string& mode);
std::string modeName(Mode mode);
bool needsIv(Mode mode);
bool isAead(Mode mode);
bool isNonceSensitive(Mode mode);
size_t expectedIvLen(Mode mode);

Result encrypt(Mode mode, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
               const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad);

std::vector<uint8_t> decrypt(Mode mode, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                             const std::vector<uint8_t>& ciphertext,
                             const std::vector<uint8_t>& aad,
                             const std::vector<uint8_t>& tag);

} // namespace aes_tool
