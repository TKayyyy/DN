#include "mlkem.h"
#include "utils.h"

#include <oqs/oqs.h>

#include <cstdio>
#include <filesystem>
#include <memory>
#include <stdexcept>

namespace mlkem {
namespace {

using KemPtr = std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)>;

KemPtr newKem(ParamSet param) {
    KemPtr kem(OQS_KEM_new(oqsAlgoName(param)), OQS_KEM_free);
    if (!kem) {
        throw std::runtime_error(std::string("liboqs does not support ") + oqsAlgoName(param));
    }
    return kem;
}

std::string pubLabel(ParamSet p) { return algoLabel(p) + " PUBLIC KEY"; }
std::string privLabel(ParamSet p) { return algoLabel(p) + " PRIVATE KEY"; }

void checkLen(const std::vector<uint8_t>& data, size_t expected, const std::string& what) {
    if (data.size() != expected) throw std::runtime_error(what + " has invalid length");
}

} // namespace

ParamSet parseParamSet(const std::string& name) {
    if (name == "mlkem-512" || name == "ml-kem-512" || name == "ML-KEM-512") return ParamSet::MLKEM512;
    if (name == "mlkem-768" || name == "ml-kem-768" || name == "ML-KEM-768") return ParamSet::MLKEM768;
    if (name == "mlkem-1024" || name == "ml-kem-1024" || name == "ML-KEM-1024") return ParamSet::MLKEM1024;
    throw std::invalid_argument("Unsupported ML-KEM parameter set: " + name);
}

const char* oqsAlgoName(ParamSet p) {
    switch (p) {
        case ParamSet::MLKEM512: return "ML-KEM-512";
        case ParamSet::MLKEM768: return "ML-KEM-768";
        case ParamSet::MLKEM1024: return "ML-KEM-1024";
    }
    return "ML-KEM-512";
}

std::string algoLabel(ParamSet p) {
    return oqsAlgoName(p);
}

bool keygen(const std::string& pubFile, const std::string& privFile,
            ParamSet param, const std::string& format) {
    auto kem = newKem(param);
    std::vector<uint8_t> pub(kem->length_public_key);
    std::vector<uint8_t> priv(kem->length_secret_key);
    if (OQS_KEM_keypair(kem.get(), pub.data(), priv.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM keygen failed");
    }
    return utils::saveKey(pubFile, pub, pubLabel(param), format) &&
           utils::saveKey(privFile, priv, privLabel(param), format);
}

bool encaps(const std::string& pubFile, const std::string& ctFile, const std::string& ssFile,
            ParamSet param) {
    auto kem = newKem(param);
    const auto pub = loadPubKey(pubFile, param);
    checkLen(pub, kem->length_public_key, "ML-KEM public key");
    std::vector<uint8_t> ct(kem->length_ciphertext);
    std::vector<uint8_t> ss(kem->length_shared_secret);
    if (OQS_KEM_encaps(kem.get(), ct.data(), ss.data(), pub.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM encapsulation failed");
    }
    return utils::writeFile(ctFile, ct) && utils::writeFile(ssFile, ss);
}

bool decaps(const std::string& privFile, const std::string& ctFile, const std::string& ssFile,
            ParamSet param) {
    auto kem = newKem(param);
    const auto priv = loadPrivKey(privFile, param);
    const auto ct = utils::readFile(ctFile);
    checkLen(priv, kem->length_secret_key, "ML-KEM private key");
    checkLen(ct, kem->length_ciphertext, "ML-KEM ciphertext");
    std::vector<uint8_t> ss(kem->length_shared_secret);
    if (OQS_KEM_decaps(kem.get(), ss.data(), ct.data(), priv.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ML-KEM decapsulation failed");
    }
    return utils::writeFile(ssFile, ss);
}

int batchDecaps(const std::string& privFile, const std::string& ctFile, int count, ParamSet param) {
    if (count < 0) throw std::invalid_argument("count must be non-negative");
    int ok = 0;
    const auto tmp = std::filesystem::temp_directory_path();
    for (int i = 0; i < count; ++i) {
        try {
            const auto out = (tmp / ("lab6_batch_ss_" + std::to_string(i) + ".bin")).string();
            if (decaps(privFile, ctFile, out, param)) ++ok;
        } catch (...) {
        }
    }
    return ok;
}

bool compareSharedSecrets(const std::string& ssFile1, const std::string& ssFile2) {
    return utils::constTimeEqual(utils::readFile(ssFile1), utils::readFile(ssFile2));
}

std::vector<uint8_t> loadPubKey(const std::string& path, ParamSet param) {
    return utils::loadKey(path, pubLabel(param));
}

std::vector<uint8_t> loadPrivKey(const std::string& path, ParamSet param) {
    return utils::loadKey(path, privLabel(param));
}

} // namespace mlkem
