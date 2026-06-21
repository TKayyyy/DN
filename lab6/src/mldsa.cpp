#include "mldsa.h"
#include "utils.h"

#include <oqs/oqs.h>

#include <cstdio>
#include <memory>
#include <stdexcept>

namespace mldsa {
namespace {

using SigPtr = std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)>;

SigPtr newSig(ParamSet param) {
    SigPtr sig(OQS_SIG_new(oqsAlgoName(param)), OQS_SIG_free);
    if (!sig) {
        throw std::runtime_error(std::string("liboqs does not support ") + oqsAlgoName(param));
    }
    return sig;
}

std::string pubLabel(ParamSet p) { return algoLabel(p) + " PUBLIC KEY"; }
std::string privLabel(ParamSet p) { return algoLabel(p) + " PRIVATE KEY"; }

void checkLen(const std::vector<uint8_t>& data, size_t expected, const std::string& what) {
    if (data.size() != expected) {
        throw std::runtime_error(what + " has invalid length");
    }
}

} // namespace

ParamSet parseParamSet(const std::string& name) {
    if (name == "mldsa-44" || name == "ml-dsa-44" || name == "ML-DSA-44") return ParamSet::MLDSA44;
    if (name == "mldsa-65" || name == "ml-dsa-65" || name == "ML-DSA-65") return ParamSet::MLDSA65;
    if (name == "mldsa-87" || name == "ml-dsa-87" || name == "ML-DSA-87") return ParamSet::MLDSA87;
    throw std::invalid_argument("Unsupported ML-DSA parameter set: " + name);
}

const char* oqsAlgoName(ParamSet p) {
    switch (p) {
        case ParamSet::MLDSA44: return "ML-DSA-44";
        case ParamSet::MLDSA65: return "ML-DSA-65";
        case ParamSet::MLDSA87: return "ML-DSA-87";
    }
    return "ML-DSA-44";
}

std::string algoLabel(ParamSet p) {
    return oqsAlgoName(p);
}

bool keygen(const std::string& pubFile, const std::string& privFile,
            ParamSet param, const std::string& format) {
    auto sig = newSig(param);
    std::vector<uint8_t> pub(sig->length_public_key);
    std::vector<uint8_t> priv(sig->length_secret_key);
    if (OQS_SIG_keypair(sig.get(), pub.data(), priv.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ML-DSA keygen failed");
    }
    return utils::saveKey(pubFile, pub, pubLabel(param), format) &&
           utils::saveKey(privFile, priv, privLabel(param), format);
}

bool sign(const std::string& privFile, const std::string& inFile,
          const std::string& outFile, ParamSet param, const std::string& encode) {
    const auto priv = loadPrivKey(privFile, param);
    const auto msg = utils::readFile(inFile);
    const auto sig = signBytes(priv, msg, param);
    return utils::writeFile(outFile, utils::encodeData(sig, encode));
}

bool verify(const std::string& pubFile, const std::string& inFile,
            const std::string& sigFile, ParamSet param, const std::string& encode) {
    const auto pub = loadPubKey(pubFile, param);
    const auto msg = utils::readFile(inFile);
    const auto sig = utils::decodeData(utils::readFile(sigFile), encode);
    return verifyBytes(pub, msg, sig, param);
}

int batchVerify(const std::string& pubFile,
                const std::vector<std::pair<std::string, std::string>>& files,
                ParamSet param, const std::string& encode) {
    const auto pub = loadPubKey(pubFile, param);
    int ok = 0;
    for (size_t i = 0; i < files.size(); ++i) {
        bool valid = false;
        try {
            const auto msg = utils::readFile(files[i].first);
            const auto sig = utils::decodeData(utils::readFile(files[i].second), encode);
            valid = verifyBytes(pub, msg, sig, param);
        } catch (...) {
            valid = false;
        }
        if (valid) ++ok;
        std::printf("[%zu/%zu] %s %s -> %s\n", i + 1, files.size(),
                    files[i].first.c_str(), files[i].second.c_str(),
                    valid ? "VALID" : "INVALID");
    }
    return ok;
}

std::vector<uint8_t> signBytes(const std::vector<uint8_t>& privKey,
                               const std::vector<uint8_t>& message,
                               ParamSet param) {
    auto sig = newSig(param);
    checkLen(privKey, sig->length_secret_key, "ML-DSA private key");
    std::vector<uint8_t> signature(sig->length_signature);
    size_t sigLen = 0;
    if (OQS_SIG_sign(sig.get(), signature.data(), &sigLen,
                     message.data(), message.size(), privKey.data()) != OQS_SUCCESS) {
        throw std::runtime_error("ML-DSA signing failed");
    }
    signature.resize(sigLen);
    return signature;
}

bool verifyBytes(const std::vector<uint8_t>& pubKey,
                 const std::vector<uint8_t>& message,
                 const std::vector<uint8_t>& signature,
                 ParamSet param) {
    auto sig = newSig(param);
    checkLen(pubKey, sig->length_public_key, "ML-DSA public key");
    if (signature.size() > sig->length_signature) return false;
    const auto rc = OQS_SIG_verify(sig.get(), message.data(), message.size(),
                                   signature.data(), signature.size(), pubKey.data());
    return rc == OQS_SUCCESS;
}

std::vector<uint8_t> loadPubKey(const std::string& path, ParamSet param) {
    return utils::loadKey(path, pubLabel(param));
}

std::vector<uint8_t> loadPrivKey(const std::string& path, ParamSet param) {
    return utils::loadKey(path, privLabel(param));
}

} // namespace mldsa
