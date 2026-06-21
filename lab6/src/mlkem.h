#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace mlkem {

enum class ParamSet { MLKEM512, MLKEM768, MLKEM1024 };

ParamSet parseParamSet(const std::string& name);
const char* oqsAlgoName(ParamSet p);
std::string algoLabel(ParamSet p);

bool keygen(const std::string& pubFile, const std::string& privFile,
            ParamSet param = ParamSet::MLKEM512,
            const std::string& format = "pem");

bool encaps(const std::string& pubFile, const std::string& ctFile, const std::string& ssFile,
            ParamSet param = ParamSet::MLKEM512);

bool decaps(const std::string& privFile, const std::string& ctFile, const std::string& ssFile,
            ParamSet param = ParamSet::MLKEM512);

int batchDecaps(const std::string& privFile, const std::string& ctFile, int count,
                ParamSet param = ParamSet::MLKEM512);

bool compareSharedSecrets(const std::string& ssFile1, const std::string& ssFile2);

std::vector<uint8_t> loadPubKey(const std::string& path, ParamSet param = ParamSet::MLKEM512);
std::vector<uint8_t> loadPrivKey(const std::string& path, ParamSet param = ParamSet::MLKEM512);

} // namespace mlkem
