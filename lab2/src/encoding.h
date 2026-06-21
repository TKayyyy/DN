#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace encoding {

std::string to_hex(const uint8_t* data, size_t len);
std::string to_hex(const std::vector<uint8_t>& data);
std::vector<uint8_t> from_hex(const std::string& hex);
std::string json_get_string(const std::string& json, const std::string& key, const std::string& fallback = "");

} // namespace encoding
