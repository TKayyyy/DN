#include "encoding.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <regex>
#include <sstream>
#include <stdexcept>

namespace encoding {
namespace {

const char* B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int b64Value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    if (c == '=') return -2;
    return -1;
}

} // namespace

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open file for reading: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

bool writeFile(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary);
    if (!out) return false;
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    return out.good();
}

bool writeTextFile(const std::string& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary);
    if (!out) return false;
    out << text;
    return out.good();
}

std::string toHex(const std::vector<uint8_t>& data) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : data) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

std::vector<uint8_t> fromHex(const std::string& hex) {
    std::string s;
    for (unsigned char c : hex) if (!std::isspace(c)) s.push_back(static_cast<char>(std::tolower(c)));
    if (s.size() % 2 != 0) throw std::invalid_argument("hex length is odd");
    auto val = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::invalid_argument("invalid hex character");
    };
    std::vector<uint8_t> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) out.push_back(static_cast<uint8_t>((val(s[i]) << 4) | val(s[i + 1])));
    return out;
}

std::string toBase64(const std::vector<uint8_t>& data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (size_t i = 0; i < data.size(); i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = i + 1 < data.size() ? data[i + 1] : 0;
        const uint32_t b2 = i + 2 < data.size() ? data[i + 2] : 0;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(B64[(triple >> 18) & 0x3f]);
        out.push_back(B64[(triple >> 12) & 0x3f]);
        out.push_back(i + 1 < data.size() ? B64[(triple >> 6) & 0x3f] : '=');
        out.push_back(i + 2 < data.size() ? B64[triple & 0x3f] : '=');
    }
    return out;
}

std::vector<uint8_t> fromBase64(const std::string& text) {
    std::string s;
    for (unsigned char c : text) if (!std::isspace(c)) s.push_back(static_cast<char>(c));
    if (s.size() % 4 != 0) throw std::invalid_argument("invalid base64 length");
    std::vector<uint8_t> out;
    for (size_t i = 0; i < s.size(); i += 4) {
        const int a = b64Value(s[i]), b = b64Value(s[i + 1]), c = b64Value(s[i + 2]), d = b64Value(s[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) throw std::invalid_argument("invalid base64 data");
        const uint32_t triple = (static_cast<uint32_t>(a) << 18) | (static_cast<uint32_t>(b) << 12) |
                                (static_cast<uint32_t>(c < 0 ? 0 : c) << 6) | static_cast<uint32_t>(d < 0 ? 0 : d);
        out.push_back(static_cast<uint8_t>((triple >> 16) & 0xff));
        if (c != -2) out.push_back(static_cast<uint8_t>((triple >> 8) & 0xff));
        if (d != -2) out.push_back(static_cast<uint8_t>(triple & 0xff));
    }
    return out;
}

std::vector<uint8_t> encode(const std::vector<uint8_t>& raw, const std::string& mode) {
    if (mode == "raw") return raw;
    const std::string text = mode == "hex" ? toHex(raw) : mode == "base64" ? toBase64(raw) : throw std::invalid_argument("unsupported encode mode");
    return std::vector<uint8_t>(text.begin(), text.end());
}

std::vector<uint8_t> decode(const std::vector<uint8_t>& data, const std::string& mode) {
    if (mode == "raw") return data;
    const std::string text(data.begin(), data.end());
    if (mode == "hex") return fromHex(text);
    if (mode == "base64") return fromBase64(text);
    throw std::invalid_argument("unsupported encode mode");
}

bool constTimeEqual(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else out.push_back(c);
    }
    return out;
}

std::string jsonGetString(const std::string& json, const std::string& key, const std::string& fallback) {
    const std::regex re("\"" + key + "\"\\s*:\\s*\"((?:\\\\.|[^\"])*)\"");
    std::smatch m;
    if (!std::regex_search(json, m, re)) return fallback;
    std::string out = m[1].str();
    std::string unescaped;
    for (size_t i = 0; i < out.size(); ++i) {
        if (out[i] == '\\' && i + 1 < out.size()) unescaped.push_back(out[++i]);
        else unescaped.push_back(out[i]);
    }
    return unescaped;
}

} // namespace encoding
