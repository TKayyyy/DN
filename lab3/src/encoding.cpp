#include "encoding.h"

#include <cctype>
#include <iomanip>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <regex>
#include <sstream>
#include <stdexcept>

namespace encoding {

std::string hex_encode(const std::vector<uint8_t>& data) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : data) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

std::vector<uint8_t> hex_decode(const std::string& hex) {
    std::string s;
    for (unsigned char c : hex) if (!std::isspace(c)) s.push_back(static_cast<char>(std::tolower(c)));
    if (s.size() % 2) throw std::runtime_error("Invalid hex length");
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::runtime_error("Invalid hex character");
    };
    std::vector<uint8_t> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) out.push_back(static_cast<uint8_t>((val(s[i]) << 4) | val(s[i + 1])));
    return out;
}

std::string base64_encode(const std::vector<uint8_t>& data) {
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO* mem = BIO_new(BIO_s_mem());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64, mem);
    BIO_write(b64, data.data(), static_cast<int>(data.size()));
    BIO_flush(b64);
    BUF_MEM* ptr = nullptr;
    BIO_get_mem_ptr(b64, &ptr);
    std::string out(ptr->data, ptr->length);
    BIO_free_all(b64);
    return out;
}

std::vector<uint8_t> base64_decode(const std::string& text) {
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO* mem = BIO_new_mem_buf(text.data(), static_cast<int>(text.size()));
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64, mem);
    std::vector<uint8_t> out((text.size() * 3) / 4 + 3);
    const int len = BIO_read(b64, out.data(), static_cast<int>(out.size()));
    BIO_free_all(b64);
    if (len < 0) throw std::runtime_error("Invalid base64");
    out.resize(static_cast<size_t>(len));
    return out;
}

std::string json_get_string(const std::string& json, const std::string& key) {
    const std::regex re("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
    std::smatch m;
    if (!std::regex_search(json, m, re)) throw std::runtime_error("Missing required field: " + key);
    return m[1].str();
}

int json_get_int(const std::string& json, const std::string& key) {
    const std::regex re("\"" + key + "\"\\s*:\\s*([0-9]+)");
    std::smatch m;
    if (!std::regex_search(json, m, re)) throw std::runtime_error("Missing required field: " + key);
    return std::stoi(m[1].str());
}

} // namespace encoding
