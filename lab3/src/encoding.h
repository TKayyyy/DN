#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace encoding {

std::string hex_encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> hex_decode(const std::string& hex);
std::string base64_encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> base64_decode(const std::string& text);
std::string json_get_string(const std::string& json, const std::string& key);
int json_get_int(const std::string& json, const std::string& key);

} // namespace encoding
