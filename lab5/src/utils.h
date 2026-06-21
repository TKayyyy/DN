#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace utils {

std::vector<uint8_t> readFile(const std::string& path);
bool writeFile(const std::string& path, const std::vector<uint8_t>& data);
bool writeTextFile(const std::string& path, const std::string& text);

std::string toBase64(const std::vector<uint8_t>& data);
std::vector<uint8_t> fromBase64(const std::string& b64);

std::string toHex(const std::vector<uint8_t>& data);
std::vector<uint8_t> fromHex(const std::string& hex);

std::vector<uint8_t> encode(const std::vector<uint8_t>& raw, const std::string& mode);
std::vector<uint8_t> decode(const std::vector<uint8_t>& data, const std::string& mode);

void printError(const std::string& msg);
void printSuccess(const std::string& msg);

} // namespace utils
