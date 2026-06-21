#include "ecdsa.h"
#include "utils.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>

namespace ecdsa {
namespace {

template <typename T, void (*FreeFn)(T*)>
using OpenSslPtr = std::unique_ptr<T, decltype(FreeFn)>;

int curveNid(Curve curve) {
    return curve == Curve::P384 ? NID_secp384r1 : NID_X9_62_prime256v1;
}

const EVP_MD* mdFor(const std::string& algo) {
    if (algo == "sha256") return EVP_sha256();
    if (algo == "sha384") return EVP_sha384();
    throw std::invalid_argument("Unsupported hash: " + algo + ". Supported: sha256, sha384");
}

std::vector<uint8_t> digestMessage(const std::vector<uint8_t>& message, const EVP_MD* md) {
    std::vector<uint8_t> digest(static_cast<size_t>(EVP_MD_size(md)));
    unsigned int len = 0;
    if (EVP_Digest(message.data(), message.size(), digest.data(), &len, md, nullptr) != 1) {
        throw std::runtime_error("EVP_Digest failed");
    }
    digest.resize(len);
    return digest;
}

std::vector<uint8_t> hmac(const EVP_MD* md, const std::vector<uint8_t>& key,
                          const std::vector<uint8_t>& data) {
    unsigned int len = 0;
    std::vector<uint8_t> out(static_cast<size_t>(EVP_MD_size(md)));
    if (!HMAC(md, key.data(), static_cast<int>(key.size()),
              data.data(), data.size(), out.data(), &len)) {
        throw std::runtime_error("HMAC failed");
    }
    out.resize(len);
    return out;
}

std::vector<uint8_t> bnToFixed(const BIGNUM* n, size_t len) {
    std::vector<uint8_t> out(len, 0);
    if (BN_bn2binpad(n, out.data(), static_cast<int>(out.size())) != static_cast<int>(out.size())) {
        throw std::runtime_error("BN_bn2binpad failed");
    }
    return out;
}

std::vector<uint8_t> bits2octets(const std::vector<uint8_t>& digest, const BIGNUM* order,
                                 size_t orderBytes, BN_CTX* ctx) {
    OpenSslPtr<BIGNUM, BN_free> z(BN_bin2bn(digest.data(), static_cast<int>(digest.size()), nullptr), BN_free);
    if (!z) {
        throw std::runtime_error("BN_bin2bn failed");
    }

    const int qBits = BN_num_bits(order);
    const int zBits = static_cast<int>(digest.size() * 8);
    if (zBits > qBits && BN_rshift(z.get(), z.get(), zBits - qBits) != 1) {
        throw std::runtime_error("BN_rshift failed");
    }
    if (BN_cmp(z.get(), order) >= 0 && BN_mod_sub(z.get(), z.get(), order, order, ctx) != 1) {
        throw std::runtime_error("BN_mod_sub failed");
    }
    return bnToFixed(z.get(), orderBytes);
}

BIGNUM* rfc6979Nonce(const BIGNUM* priv, const std::vector<uint8_t>& digest,
                     const BIGNUM* order, const EVP_MD* md, BN_CTX* ctx) {
    const size_t qLenBytes = static_cast<size_t>((BN_num_bits(order) + 7) / 8);
    const size_t hLen = static_cast<size_t>(EVP_MD_size(md));

    std::vector<uint8_t> x = bnToFixed(priv, qLenBytes);
    std::vector<uint8_t> h1 = bits2octets(digest, order, qLenBytes, ctx);
    std::vector<uint8_t> v(hLen, 0x01);
    std::vector<uint8_t> k(hLen, 0x00);

    std::vector<uint8_t> seed;
    seed.reserve(v.size() + 1 + x.size() + h1.size());
    seed.insert(seed.end(), v.begin(), v.end());
    seed.push_back(0x00);
    seed.insert(seed.end(), x.begin(), x.end());
    seed.insert(seed.end(), h1.begin(), h1.end());
    k = hmac(md, k, seed);
    v = hmac(md, k, v);

    seed.clear();
    seed.insert(seed.end(), v.begin(), v.end());
    seed.push_back(0x01);
    seed.insert(seed.end(), x.begin(), x.end());
    seed.insert(seed.end(), h1.begin(), h1.end());
    k = hmac(md, k, seed);
    v = hmac(md, k, v);

    while (true) {
        std::vector<uint8_t> t;
        while (t.size() < qLenBytes) {
            v = hmac(md, k, v);
            t.insert(t.end(), v.begin(), v.end());
        }
        t.resize(qLenBytes);
        OpenSslPtr<BIGNUM, BN_free> candidate(BN_bin2bn(t.data(), static_cast<int>(t.size()), nullptr), BN_free);
        if (!candidate) {
            throw std::runtime_error("BN_bin2bn failed");
        }
        if (!BN_is_zero(candidate.get()) && BN_cmp(candidate.get(), order) < 0) {
            return candidate.release();
        }

        seed.clear();
        seed.insert(seed.end(), v.begin(), v.end());
        seed.push_back(0x00);
        k = hmac(md, k, seed);
        v = hmac(md, k, v);
    }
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
    if (EVP_PKEY_base_id(key) != EVP_PKEY_EC) {
        EVP_PKEY_free(key);
        throw std::invalid_argument("Key is not an EC key");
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
    if (EVP_PKEY_base_id(key) != EVP_PKEY_EC) {
        EVP_PKEY_free(key);
        throw std::invalid_argument("Key is not an EC key");
    }
    return key;
}

void ensureCurve(const EC_KEY* ecKey, Curve expected) {
    const EC_GROUP* group = EC_KEY_get0_group(ecKey);
    if (!group || EC_GROUP_get_curve_name(group) != curveNid(expected)) {
        throw std::invalid_argument("EC key does not match the requested curve");
    }
}

} // namespace

bool keygen(const std::string& pubFile, const std::string& privFile,
            Curve curve, const std::string& format) {
    if (format != "pem" && format != "der") {
        throw std::invalid_argument("Unsupported key format: " + format);
    }

    OpenSslPtr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr),
                                                     EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), curveNid(curve)) != 1) {
        throw std::runtime_error("ECDSA keygen initialization failed");
    }

    EVP_PKEY* rawKey = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &rawKey) != 1) {
        throw std::runtime_error("ECDSA keygen failed");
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
          const std::string& outFile, Curve curve,
          const std::string& hashAlgo, const std::string& encodeMode) {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(loadPrivateKey(privFile), EVP_PKEY_free);
    OpenSslPtr<EC_KEY, EC_KEY_free> ecKey(EVP_PKEY_get1_EC_KEY(key.get()), EC_KEY_free);
    if (!ecKey) throw std::runtime_error("Cannot extract EC key");
    ensureCurve(ecKey.get(), curve);

    const EVP_MD* md = mdFor(hashAlgo);
    const auto digest = digestMessage(utils::readFile(inFile), md);

    const EC_GROUP* group = EC_KEY_get0_group(ecKey.get());
    const BIGNUM* priv = EC_KEY_get0_private_key(ecKey.get());
    if (!group || !priv) throw std::runtime_error("Private EC key is incomplete");

    OpenSslPtr<BN_CTX, BN_CTX_free> ctx(BN_CTX_new(), BN_CTX_free);
    OpenSslPtr<BIGNUM, BN_free> order(BN_new(), BN_free);
    if (!ctx || !order || EC_GROUP_get_order(group, order.get(), ctx.get()) != 1) {
        throw std::runtime_error("Cannot read EC group order");
    }

    OpenSslPtr<BIGNUM, BN_free> k(rfc6979Nonce(priv, digest, order.get(), md, ctx.get()), BN_free);
    OpenSslPtr<EC_POINT, EC_POINT_free> point(EC_POINT_new(group), EC_POINT_free);
    OpenSslPtr<BIGNUM, BN_free> x(BN_new(), BN_free);
    OpenSslPtr<BIGNUM, BN_free> r(BN_new(), BN_free);
    OpenSslPtr<BIGNUM, BN_free> s(BN_new(), BN_free);
    OpenSslPtr<BIGNUM, BN_free> e(BN_bin2bn(digest.data(), static_cast<int>(digest.size()), nullptr), BN_free);
    OpenSslPtr<BIGNUM, BN_free> tmp(BN_new(), BN_free);
    OpenSslPtr<BIGNUM, BN_free> kinv(BN_mod_inverse(nullptr, k.get(), order.get(), ctx.get()), BN_free);
    if (!point || !x || !r || !s || !e || !tmp || !kinv) {
        throw std::runtime_error("BIGNUM allocation failed");
    }

    const int excessBits = static_cast<int>(digest.size() * 8) - BN_num_bits(order.get());
    if (excessBits > 0 && BN_rshift(e.get(), e.get(), excessBits) != 1) {
        throw std::runtime_error("Digest truncation failed");
    }
    if (EC_POINT_mul(group, point.get(), k.get(), nullptr, nullptr, ctx.get()) != 1 ||
        EC_POINT_get_affine_coordinates(group, point.get(), x.get(), nullptr, ctx.get()) != 1 ||
        BN_nnmod(r.get(), x.get(), order.get(), ctx.get()) != 1 ||
        BN_mod_mul(tmp.get(), r.get(), priv, order.get(), ctx.get()) != 1 ||
        BN_mod_add(tmp.get(), tmp.get(), e.get(), order.get(), ctx.get()) != 1 ||
        BN_mod_mul(s.get(), kinv.get(), tmp.get(), order.get(), ctx.get()) != 1) {
        throw std::runtime_error("ECDSA deterministic signing failed");
    }
    if (BN_is_zero(r.get()) || BN_is_zero(s.get())) {
        throw std::runtime_error("RFC6979 produced invalid signature component");
    }

    ECDSA_SIG* rawSig = ECDSA_SIG_new();
    if (!rawSig) throw std::runtime_error("ECDSA_SIG allocation failed");
    if (ECDSA_SIG_set0(rawSig, r.release(), s.release()) != 1) {
        ECDSA_SIG_free(rawSig);
        throw std::runtime_error("ECDSA_SIG_set0 failed");
    }
    OpenSslPtr<ECDSA_SIG, ECDSA_SIG_free> sig(rawSig, ECDSA_SIG_free);

    int derLen = i2d_ECDSA_SIG(sig.get(), nullptr);
    if (derLen <= 0) throw std::runtime_error("ECDSA DER encoding failed");
    std::vector<uint8_t> der(static_cast<size_t>(derLen));
    unsigned char* p = der.data();
    if (i2d_ECDSA_SIG(sig.get(), &p) != derLen) {
        throw std::runtime_error("ECDSA DER encoding failed");
    }
    return utils::writeFile(outFile, utils::encode(der, encodeMode));
}

bool verify(const std::string& pubFile, const std::string& inFile,
            const std::string& sigFile, Curve curve,
            const std::string& hashAlgo, const std::string& encodeMode) {
    OpenSslPtr<EVP_PKEY, EVP_PKEY_free> key(loadPublicKey(pubFile), EVP_PKEY_free);
    OpenSslPtr<EC_KEY, EC_KEY_free> ecKey(EVP_PKEY_get1_EC_KEY(key.get()), EC_KEY_free);
    if (!ecKey) throw std::runtime_error("Cannot extract EC public key");
    ensureCurve(ecKey.get(), curve);

    const EVP_MD* md = mdFor(hashAlgo);
    const auto digest = digestMessage(utils::readFile(inFile), md);
    const auto sigRaw = utils::decode(utils::readFile(sigFile), encodeMode);
    const unsigned char* p = sigRaw.data();
    OpenSslPtr<ECDSA_SIG, ECDSA_SIG_free> sig(d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(sigRaw.size())),
                                               ECDSA_SIG_free);
    if (!sig || p != sigRaw.data() + sigRaw.size()) {
        return false;
    }

    const int ret = ECDSA_do_verify(digest.data(), static_cast<int>(digest.size()), sig.get(), ecKey.get());
    if (ret < 0) throw std::runtime_error("ECDSA verification error");
    return ret == 1;
}

int batchVerify(const std::string& pubFile,
                const std::vector<std::pair<std::string, std::string>>& files,
                Curve curve, const std::string& hashAlgo, const std::string& encodeMode) {
    int ok = 0;
    for (size_t i = 0; i < files.size(); ++i) {
        bool valid = false;
        try {
            valid = verify(pubFile, files[i].first, files[i].second, curve, hashAlgo, encodeMode);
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

} // namespace ecdsa
