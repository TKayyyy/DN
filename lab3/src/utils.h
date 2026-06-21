#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace utils {

std::vector<uint8_t> read_file(const std::string& path);
void write_file(const std::string& path, const std::vector<uint8_t>& data);
void write_text(const std::string& path, const std::string& text);
std::string read_text(const std::string& path);
void require(bool condition, const std::string& message);
std::string now_utc_iso8601();
std::string dirname_of(const std::string& path);
std::string replace_extension(const std::string& path, const std::string& ext);
std::vector<uint8_t> random_bytes(size_t n);

} // namespace utils
