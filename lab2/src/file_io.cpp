#include "file_io.h"

#include "encoding.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <random>
#include <stdexcept>

namespace file_io {

std::vector<uint8_t> read_all(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open file for reading: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_all(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary);
    if (!out) throw std::runtime_error("cannot open file for writing: " + path);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

void write_text(const std::string& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary);
    if (!out) throw std::runtime_error("cannot open file for writing: " + path);
    out << text;
}

std::array<uint8_t, 16> load_exact16(const std::string& path, const std::string& label) {
    auto data = read_all(path);
    if (data.size() != 16) throw std::runtime_error(label + " must be exactly 16 bytes");
    std::array<uint8_t, 16> out{};
    std::copy(data.begin(), data.end(), out.begin());
    return out;
}

std::array<uint8_t, 16> load_exact16_hex(const std::string& hex, const std::string& label) {
    auto data = encoding::from_hex(hex);
    if (data.size() != 16) throw std::runtime_error(label + " hex must encode exactly 16 bytes");
    std::array<uint8_t, 16> out{};
    std::copy(data.begin(), data.end(), out.begin());
    return out;
}

void random_key_iv(const std::string& key_path, const std::string& iv_path) {
    std::random_device rd;
    std::vector<uint8_t> key(16), iv(16);
    for (auto& b : key) b = static_cast<uint8_t>(rd());
    for (auto& b : iv) b = static_cast<uint8_t>(rd());
    write_all(key_path, key);
    write_all(iv_path, iv);
}

} // namespace file_io
