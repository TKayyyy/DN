#pragma once

#include "aes_tool.h"

#include <cstdint>
#include <string>
#include <vector>

namespace misuse_guard {

void checkEcbAllowed(size_t inputSize, bool allowEcb);
void checkKeyLength(aes_tool::Mode mode, const std::vector<uint8_t>& key);
void checkAndRecordNonce(aes_tool::Mode mode, const std::vector<uint8_t>& key,
                         const std::vector<uint8_t>& nonce,
                         const std::string& historyPath = "nonce_history.db");

} // namespace misuse_guard
