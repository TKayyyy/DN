#pragma once

#include "aes128.h"

#include <string>
#include <vector>

namespace xts_demo {

void process_file(const std::string& in_path,
                  const std::string& out_path,
                  const std::vector<uint8_t>& key,
                  const aes128::Block& tweak_seed,
                  bool verbose = false);

} // namespace xts_demo
