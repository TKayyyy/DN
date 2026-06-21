#pragma once

#include <string>
#include <utility>
#include <vector>

namespace ecdsa {

enum class Curve { P256, P384 };

bool keygen(const std::string& pubFile, const std::string& privFile,
            Curve curve = Curve::P256, const std::string& format = "pem");

bool sign(const std::string& privFile, const std::string& inFile,
          const std::string& outFile, Curve curve = Curve::P256,
          const std::string& hashAlgo = "sha256",
          const std::string& encode = "raw");

bool verify(const std::string& pubFile, const std::string& inFile,
            const std::string& sigFile, Curve curve = Curve::P256,
            const std::string& hashAlgo = "sha256",
            const std::string& encode = "raw");

int batchVerify(const std::string& pubFile,
                const std::vector<std::pair<std::string, std::string>>& files,
                Curve curve = Curve::P256,
                const std::string& hashAlgo = "sha256",
                const std::string& encode = "raw");

} // namespace ecdsa
