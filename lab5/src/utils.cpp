#include "utils.h"

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace utils {

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Cannot open file for reading: " + path);
    }
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
}

bool writeFile(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary);
    if (!out) {
        return false;
    }
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    return out.good();
}

bool writeTextFile(const std::string& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary);
    if (!out) {
        return false;
    }
    out << text;
    return out.good();
}

std::string toBase64(const std::vector<uint8_t>& data) {
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO* mem = BIO_new(BIO_s_mem());
    if (!b64 || !mem) {
        BIO_free_all(b64);
        BIO_free_all(mem);
        throw std::runtime_error("BIO allocation failed");
    }
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64, mem);
    BIO_write(b64, data.data(), static_cast<int>(data.size()));
    BIO_flush(b64);

    BUF_MEM* buffer = nullptr;
    BIO_get_mem_ptr(b64, &buffer);
    std::string out(buffer->data, buffer->length);
    BIO_free_all(b64);
    return out;
}

std::vector<uint8_t> fromBase64(const std::string& b64Text) {
    std::string compact;
    compact.reserve(b64Text.size());
    for (unsigned char c : b64Text) {
        if (!std::isspace(c)) {
            compact.push_back(static_cast<char>(c));
        }
    }

    BIO* b64 = BIO_new(BIO_f_base64());
    BIO* mem = BIO_new_mem_buf(compact.data(), static_cast<int>(compact.size()));
    if (!b64 || !mem) {
        BIO_free_all(b64);
        BIO_free_all(mem);
        throw std::runtime_error("BIO allocation failed");
    }
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64, mem);

    std::vector<uint8_t> out((compact.size() * 3) / 4 + 4);
    int len = BIO_read(b64, out.data(), static_cast<int>(out.size()));
    BIO_free_all(b64);
    if (len < 0) {
        throw std::runtime_error("Invalid base64 data");
    }
    out.resize(static_cast<size_t>(len));
    return out;
}

std::string toHex(const std::vector<uint8_t>& data) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : data) {
        oss << std::setw(2) << static_cast<int>(b);
    }
    return oss.str();
}

std::vector<uint8_t> fromHex(const std::string& hexText) {
    std::string compact;
    compact.reserve(hexText.size());
    for (unsigned char c : hexText) {
        if (!std::isspace(c)) {
            compact.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    if (compact.size() % 2 != 0) {
        throw std::invalid_argument("Hex input has odd length");
    }
    std::vector<uint8_t> out;
    out.reserve(compact.size() / 2);
    for (size_t i = 0; i < compact.size(); i += 2) {
        auto hexValue = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            throw std::invalid_argument("Invalid hex character");
        };
        out.push_back(static_cast<uint8_t>((hexValue(compact[i]) << 4) | hexValue(compact[i + 1])));
    }
    return out;
}

std::vector<uint8_t> encode(const std::vector<uint8_t>& raw, const std::string& mode) {
    if (mode == "raw" || mode == "der") {
        return raw;
    }
    if (mode == "base64") {
        const std::string s = toBase64(raw);
        return std::vector<uint8_t>(s.begin(), s.end());
    }
    if (mode == "hex") {
        const std::string s = toHex(raw);
        return std::vector<uint8_t>(s.begin(), s.end());
    }
    throw std::invalid_argument("Unsupported encoding: " + mode);
}

std::vector<uint8_t> decode(const std::vector<uint8_t>& data, const std::string& mode) {
    if (mode == "raw" || mode == "der") {
        return data;
    }
    const std::string text(data.begin(), data.end());
    if (mode == "base64") {
        return fromBase64(text);
    }
    if (mode == "hex") {
        return fromHex(text);
    }
    throw std::invalid_argument("Unsupported encoding: " + mode);
}

void printError(const std::string& msg) {
    std::cerr << "ERROR: " << msg << '\n';
}

void printSuccess(const std::string& msg) {
    std::cout << msg << '\n';
}

} // namespace utils
