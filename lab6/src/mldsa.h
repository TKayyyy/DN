#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace mldsa {

enum class ParamSet { MLDSA44, MLDSA65, MLDSA87 };

ParamSet parseParamSet(const std::string& name);
const char* oqsAlgoName(ParamSet p);
std::string algoLabel(ParamSet p);

bool keygen(const std::string& pubFile, const std::string& privFile,
            ParamSet param = ParamSet::MLDSA44,
            const std::string& format = "pem");

bool sign(const std::string& privFile, const std::string& inFile,
          const std::string& outFile,
          ParamSet param = ParamSet::MLDSA44,
          const std::string& encode = "raw");

bool verify(const std::string& pubFile, const std::string& inFile,
            const std::string& sigFile,
            ParamSet param = ParamSet::MLDSA44,
            const std::string& encode = "raw");

int batchVerify(const std::string& pubFile,
                const std::vector<std::pair<std::string, std::string>>& files,
                ParamSet param = ParamSet::MLDSA44,
                const std::string& encode = "raw");

std::vector<uint8_t> signBytes(const std::vector<uint8_t>& privKey,
                               const std::vector<uint8_t>& message,
                               ParamSet param = ParamSet::MLDSA44);

bool verifyBytes(const std::vector<uint8_t>& pubKey,
                 const std::vector<uint8_t>& message,
                 const std::vector<uint8_t>& signature,
                 ParamSet param = ParamSet::MLDSA44);

std::vector<uint8_t> loadPubKey(const std::string& path, ParamSet param = ParamSet::MLDSA44);
std::vector<uint8_t> loadPrivKey(const std::string& path, ParamSet param = ParamSet::MLDSA44);

} // namespace mldsa
