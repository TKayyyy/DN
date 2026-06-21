#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace file_io {

std::vector<uint8_t> read_all(const std::string& path);
void write_all(const std::string& path, const std::vector<uint8_t>& data);
void write_text(const std::string& path, const std::string& text);
std::array<uint8_t, 16> load_exact16(const std::string& path, const std::string& label);
std::array<uint8_t, 16> load_exact16_hex(const std::string& hex, const std::string& label);
void random_key_iv(const std::string& key_path, const std::string& iv_path);

} // namespace file_io
