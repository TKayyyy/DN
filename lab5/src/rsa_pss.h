#pragma once

#include <string>
#include <utility>
#include <vector>

namespace rsapss {

bool keygen(const std::string& pubFile, const std::string& privFile,
            int bits = 3072, const std::string& format = "pem");

bool sign(const std::string& privFile, const std::string& inFile,
          const std::string& outFile,
          const std::string& hashAlgo = "sha256",
          const std::string& encode = "raw");

bool verify(const std::string& pubFile, const std::string& inFile,
            const std::string& sigFile,
            const std::string& hashAlgo = "sha256",
            const std::string& encode = "raw");

int batchVerify(const std::string& pubFile,
                const std::vector<std::pair<std::string, std::string>>& files,
                const std::string& hashAlgo = "sha256",
                const std::string& encode = "raw");

} // namespace rsapss
