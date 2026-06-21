#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace encoding {

std::vector<uint8_t> readFile(const std::string& path);
bool writeFile(const std::string& path, const std::vector<uint8_t>& data);
bool writeTextFile(const std::string& path, const std::string& text);

std::string toHex(const std::vector<uint8_t>& data);
std::vector<uint8_t> fromHex(const std::string& hex);
std::string toBase64(const std::vector<uint8_t>& data);
std::vector<uint8_t> fromBase64(const std::string& text);

std::vector<uint8_t> encode(const std::vector<uint8_t>& raw, const std::string& mode);
std::vector<uint8_t> decode(const std::vector<uint8_t>& data, const std::string& mode);

bool constTimeEqual(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b);
std::string jsonEscape(const std::string& s);
std::string jsonGetString(const std::string& json, const std::string& key, const std::string& fallback = "");

} // namespace encoding
