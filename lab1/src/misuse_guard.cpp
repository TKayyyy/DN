#include "misuse_guard.h"

#include "encoding.h"

#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/sha.h>

#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>

namespace misuse_guard {

void checkEcbAllowed(size_t inputSize, bool allowEcb) {
    std::cerr << "WARNING: ECB leaks repeated plaintext block patterns and is unsafe for real data.\n";
    if (inputSize > 16 * 1024 && !allowEcb) {
        throw std::runtime_error("ECB refused for input > 16 KiB. Use --allow-ecb only for demonstration.");
    }
}

void checkKeyLength(aes_tool::Mode mode, const std::vector<uint8_t>& key) {
    if (mode == aes_tool::Mode::XTS) {
        if (key.size() != 64) throw std::invalid_argument("XTS requires 64-byte key for AES-256-XTS");
    } else if (key.size() != 32) {
        throw std::invalid_argument("AES-256 modes require 32-byte key");
    }
}

void checkAndRecordNonce(aes_tool::Mode mode, const std::vector<uint8_t>& key,
                         const std::vector<uint8_t>& nonce,
                         const std::string& historyPath) {
    if (!aes_tool::isNonceSensitive(mode)) return;
    CryptoPP::SHA256 hash;
    std::vector<uint8_t> digest(hash.DigestSize());
    hash.Update(key.data(), key.size());
    hash.Update(nonce.data(), nonce.size());
    hash.Final(digest.data());
    const std::string entry = aes_tool::modeName(mode) + ":" + encoding::toHex(digest);

    std::set<std::string> seen;
    {
        std::ifstream in(historyPath);
        std::string line;
        while (std::getline(in, line)) seen.insert(line);
    }
    if (seen.count(entry)) {
        throw std::runtime_error("NONCE REUSE DETECTED for " + aes_tool::modeName(mode));
    }
    std::ofstream out(historyPath, std::ios::app);
    if (!out) throw std::runtime_error("Cannot open nonce history file: " + historyPath);
    out << entry << '\n';
}

} // namespace misuse_guard
