#include "utils.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace utils {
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

std::string compactBase64(const std::string& text) {
    std::string out;
    for (unsigned char c : text) {
        if (!std::isspace(c)) out.push_back(static_cast<char>(c));
    }
    return out;
}

} // namespace

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot open file for reading: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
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
    const std::string s = compactBase64(text);
    if (s.size() % 4 != 0) throw std::invalid_argument("Invalid base64 length");
    std::vector<uint8_t> out;
    out.reserve((s.size() / 4) * 3);
    for (size_t i = 0; i < s.size(); i += 4) {
        const int a = b64Value(s[i]);
        const int b = b64Value(s[i + 1]);
        const int c = b64Value(s[i + 2]);
        const int d = b64Value(s[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) throw std::invalid_argument("Invalid base64 data");
        const uint32_t triple = (static_cast<uint32_t>(a) << 18) |
                                (static_cast<uint32_t>(b) << 12) |
                                (static_cast<uint32_t>(c < 0 ? 0 : c) << 6) |
                                static_cast<uint32_t>(d < 0 ? 0 : d);
        out.push_back(static_cast<uint8_t>((triple >> 16) & 0xff));
        if (c != -2) out.push_back(static_cast<uint8_t>((triple >> 8) & 0xff));
        if (d != -2) out.push_back(static_cast<uint8_t>(triple & 0xff));
    }
    return out;
}

std::string toHex(const std::vector<uint8_t>& data) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : data) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

std::vector<uint8_t> encodeData(const std::vector<uint8_t>& raw, const std::string& mode) {
    if (mode == "raw") return raw;
    if (mode == "base64") {
        const auto s = toBase64(raw);
        return std::vector<uint8_t>(s.begin(), s.end());
    }
    if (mode == "hex") {
        const auto s = toHex(raw);
        return std::vector<uint8_t>(s.begin(), s.end());
    }
    throw std::invalid_argument("Unsupported encoding: " + mode);
}

std::vector<uint8_t> decodeData(const std::vector<uint8_t>& data, const std::string& mode) {
    if (mode == "raw") return data;
    const std::string text(data.begin(), data.end());
    if (mode == "base64") return fromBase64(text);
    throw std::invalid_argument("Unsupported decoding: " + mode);
}

std::string wrapPem(const std::vector<uint8_t>& data, const std::string& label) {
    const std::string b64 = toBase64(data);
    std::ostringstream oss;
    oss << "-----BEGIN " << label << "-----\n";
    for (size_t i = 0; i < b64.size(); i += 64) oss << b64.substr(i, 64) << '\n';
    oss << "-----END " << label << "-----\n";
    return oss.str();
}

std::vector<uint8_t> unwrapPem(const std::string& pem, const std::string& label) {
    const std::string begin = "-----BEGIN " + label + "-----";
    const std::string end = "-----END " + label + "-----";
    const auto bpos = pem.find(begin);
    const auto epos = pem.find(end);
    if (bpos == std::string::npos || epos == std::string::npos || epos <= bpos) {
        throw std::runtime_error("PEM label not found: " + label);
    }
    const auto start = bpos + begin.size();
    return fromBase64(pem.substr(start, epos - start));
}

bool saveKey(const std::string& path, const std::vector<uint8_t>& keyData,
             const std::string& label, const std::string& format) {
    if (format == "raw") return writeFile(path, keyData);
    if (format == "pem") return writeTextFile(path, wrapPem(keyData, label));
    throw std::invalid_argument("Unsupported key format: " + format);
}

std::vector<uint8_t> loadKey(const std::string& path, const std::string& label) {
    auto data = readFile(path);
    const std::string text(data.begin(), data.end());
    if (text.find("-----BEGIN ") != std::string::npos) return unwrapPem(text, label);
    return data;
}

bool constTimeEqual(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

std::string nowISO8601() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

std::string futureISO8601(int days) {
    const auto future = std::chrono::system_clock::now() + std::chrono::hours(24 * days);
    const std::time_t t = std::chrono::system_clock::to_time_t(future);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

std::string jsonEscape(const std::string& s) {
    std::ostringstream oss;
    for (char c : s) {
        switch (c) {
            case '\\': oss << "\\\\"; break;
            case '"': oss << "\\\""; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default: oss << c; break;
        }
    }
    return oss.str();
}

std::string jsonGetString(const std::string& json, const std::string& key) {
    const auto quotedKey = "\"" + key + "\"";
    auto pos = json.find(quotedKey);
    if (pos == std::string::npos) throw std::runtime_error("Missing JSON field: " + key);

    pos = json.find(':', pos + quotedKey.size());
    if (pos == std::string::npos) throw std::runtime_error("Malformed JSON field: " + key);

    ++pos;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != '"') throw std::runtime_error("JSON field is not a string: " + key);
    ++pos;

    std::string out;
    bool escaped = false;
    for (; pos < json.size(); ++pos) {
        const char c = json[pos];
        if (escaped) {
            out.push_back('\\');
            out.push_back(c);
            escaped = false;
            continue;
        }
        if (c == '\\') {
            escaped = true;
            continue;
        }
        if (c == '"') break;
        out.push_back(c);
    }
    if (pos >= json.size() || json[pos] != '"') throw std::runtime_error("Unterminated JSON string: " + key);

    std::string unescaped;
    for (size_t i = 0; i < out.size(); ++i) {
        if (out[i] == '\\' && i + 1 < out.size()) {
            const char n = out[++i];
            if (n == 'n') unescaped.push_back('\n');
            else if (n == 'r') unescaped.push_back('\r');
            else if (n == 't') unescaped.push_back('\t');
            else unescaped.push_back(n);
        } else {
            unescaped.push_back(out[i]);
        }
    }
    return unescaped;
}

void printError(const std::string& msg) { std::cerr << "ERROR: " << msg << '\n'; }
void printSuccess(const std::string& msg) { std::cout << msg << '\n'; }
void printInfo(const std::string& msg) { std::cout << msg << '\n'; }

} // namespace utils
