#pragma once

#include "aes_tool.h"

#include <cstdint>
#include <vector>

namespace iv_manager {

std::vector<uint8_t> generateIv(aes_tool::Mode mode);
void validateIv(aes_tool::Mode mode, const std::vector<uint8_t>& iv);

} // namespace iv_manager
