#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace utils {

std::vector<uint8_t> readFile(const std::string& path);
bool writeFile(const std::string& path, const std::vector<uint8_t>& data);
bool writeTextFile(const std::string& path, const std::string& text);

std::string toBase64(const std::vector<uint8_t>& data);
std::vector<uint8_t> fromBase64(const std::string& text);
std::string toHex(const std::vector<uint8_t>& data);

std::vector<uint8_t> encodeData(const std::vector<uint8_t>& raw, const std::string& mode);
std::vector<uint8_t> decodeData(const std::vector<uint8_t>& data, const std::string& mode);

std::string wrapPem(const std::vector<uint8_t>& data, const std::string& label);
std::vector<uint8_t> unwrapPem(const std::string& pem, const std::string& label);
bool saveKey(const std::string& path, const std::vector<uint8_t>& keyData,
             const std::string& label, const std::string& format = "pem");
std::vector<uint8_t> loadKey(const std::string& path, const std::string& label);

bool constTimeEqual(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b);
std::string nowISO8601();
std::string futureISO8601(int days);

std::string jsonEscape(const std::string& s);
std::string jsonGetString(const std::string& json, const std::string& key);

void printError(const std::string& msg);
void printSuccess(const std::string& msg);
void printInfo(const std::string& msg);

} // namespace utils
