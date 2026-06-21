#include "rsa_pss.h"
#include "utils.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <cstdio>
#include <memory>
#include <stdexcept>

namespace rsapss {
namespace {

template <typename T, void (*FreeFn)(T*)>
using OpenSslPtr = std::unique_ptr<T, decltype(FreeFn)>;

const EVP_MD* mdFor(const std::string& algo) {
    if (algo == "sha256") return EVP_sha256();
    if (algo == "sha384") return EVP_sha384();
    throw std::invalid_argument("Unsupported hash: " + algo + ". Supported: sha256, sha384");
}

EVP_PKEY* loadPrivateKey(const std::string& path) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) throw std::runtime_error("Cannot open private key: " + path);
    EVP_PKEY* key = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);
    if (!key) {
        std::rewind(fp);
        key = d2i_PrivateKey_fp(fp, nullptr);
    }
    std::fclose(fp);
    if (!key) throw std::runtime_error("Invalid private key: " + path);
    if (EVP_PKEY_base_id(key) != EVP_PKEY_RSA) {
        EVP_PKEY_free(key);
        throw std::invalid_argument("Key is not an RSA key");
    }
    return key;
}

EVP_PKEY* loadPublicKey(const std::string& path) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) throw std::runtime_error("Cannot open public key: " + path);
    EVP_PKEY* key = PEM_read_PUBKEY(fp, nullptr, nullptr, nullptr);
    if (!key) {
        std::rewind(fp);
        key = d2i_PUBKEY_fp(fp, nullptr);
    }
    std::fclose(fp);
    if (!key) throw std::runtime_error("Invalid public key: " + path);
    if (EVP_PKEY_base_id(key) != EVP_PKEY_RSA) {
        EVP_PKEY_free(key);
        throw std::invalid_argument("Key is not an RSA key");
    }
    return key;
}

void configurePss(EVP_PKEY_CTX* ctx, const EVP_MD* md) {
    if (!ctx ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) != 1 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) != 1 ||
        EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, RSA_PSS_SALTLEN_DIGEST) != 1) {
        throw std::runtime_error("Cannot configure RSA-PSS parameters");
    }
}

} // namespace

bool keygen(const std::string& pubFile, const std::string& privFile,
            int bits, const std::string& format) {
    if (format != "pem" && format != "der") {
        throw std::invalid_argument("Unsupported key format: " + format);
    }
    if (bits < 2048) {
        throw std::invalid_argument("RSA key size must be at least 2048 bits");
    }

    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr),
                                                     EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) != 1) {
        throw std::runtime_error("RSA keygen initialization failed");
    }

    EVP_PKEY* rawKey = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &rawKey) != 1) {
        throw std::runtime_error("RSA keygen failed");
    }
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(rawKey, EVP_PKEY_free);

    FILE* fp = std::fopen(privFile.c_str(), "wb");
    if (!fp) return false;
    int ok = format == "pem"
                 ? PEM_write_PrivateKey(fp, key.get(), nullptr, nullptr, 0, nullptr, nullptr)
                 : i2d_PrivateKey_fp(fp, key.get());
    std::fclose(fp);
    if (ok != 1) return false;

    fp = std::fopen(pubFile.c_str(), "wb");
    if (!fp) return false;
    ok = format == "pem" ? PEM_write_PUBKEY(fp, key.get()) : i2d_PUBKEY_fp(fp, key.get());
    std::fclose(fp);
    return ok == 1;
}

bool sign(const std::string& privFile, const std::string& inFile,
          const std::string& outFile, const std::string& hashAlgo,
          const std::string& encodeMode) {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(loadPrivateKey(privFile), EVP_PKEY_free);
    const auto msg = utils::readFile(inFile);
    const EVP_MD* md = mdFor(hashAlgo);

    OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> mdctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    EVP_PKEY_CTX* pkeyCtx = nullptr;
    if (!mdctx || EVP_DigestSignInit(mdctx.get(), &pkeyCtx, md, nullptr, key.get()) != 1) {
        throw std::runtime_error("RSA-PSS sign initialization failed");
    }
    configurePss(pkeyCtx, md);

    if (EVP_DigestSignUpdate(mdctx.get(), msg.data(), msg.size()) != 1) {
        throw std::runtime_error("RSA-PSS sign update failed");
    }
    size_t sigLen = 0;
    if (EVP_DigestSignFinal(mdctx.get(), nullptr, &sigLen) != 1) {
        throw std::runtime_error("RSA-PSS sign length failed");
    }
    std::vector<uint8_t> sig(sigLen);
    if (EVP_DigestSignFinal(mdctx.get(), sig.data(), &sigLen) != 1) {
        throw std::runtime_error("RSA-PSS sign final failed");
    }
    sig.resize(sigLen);
    return utils::writeFile(outFile, utils::encode(sig, encodeMode));
}

bool verify(const std::string& pubFile, const std::string& inFile,
            const std::string& sigFile, const std::string& hashAlgo,
            const std::string& encodeMode) {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(loadPublicKey(pubFile), EVP_PKEY_free);
    const auto msg = utils::readFile(inFile);
    const auto sig = utils::decode(utils::readFile(sigFile), encodeMode);
    const EVP_MD* md = mdFor(hashAlgo);

    OpenSslPtr<EVP_MD_CTX, EVP_MD_CTX_free> mdctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    EVP_PKEY_CTX* pkeyCtx = nullptr;
    if (!mdctx || EVP_DigestVerifyInit(mdctx.get(), &pkeyCtx, md, nullptr, key.get()) != 1) {
        throw std::runtime_error("RSA-PSS verify initialization failed");
    }
    configurePss(pkeyCtx, md);
    if (EVP_DigestVerifyUpdate(mdctx.get(), msg.data(), msg.size()) != 1) {
        throw std::runtime_error("RSA-PSS verify update failed");
    }
    const int ret = EVP_DigestVerifyFinal(mdctx.get(), sig.data(), sig.size());
    if (ret < 0) throw std::runtime_error("RSA-PSS verification error");
    return ret == 1;
}

int batchVerify(const std::string& pubFile,
                const std::vector<std::pair<std::string, std::string>>& files,
                const std::string& hashAlgo,
                const std::string& encodeMode) {
    int ok = 0;
    for (size_t i = 0; i < files.size(); ++i) {
        bool valid = false;
        try {
            valid = verify(pubFile, files[i].first, files[i].second, hashAlgo, encodeMode);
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

} // namespace rsapss
