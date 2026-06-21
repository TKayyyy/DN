#include "rsa_oaep.h"

#include "keymgmt.h"

#include <cstring>
#include <memory>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <stdexcept>

namespace rsa_oaep {

namespace {

using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

void configure_oaep(EVP_PKEY_CTX* ctx, const std::string& label) {
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0) {
        throw std::runtime_error("RSA-OAEP setup failed");
    }
    if (!label.empty()) {
        void* copy = OPENSSL_malloc(label.size());
        if (!copy) throw std::runtime_error("RSA-OAEP setup failed");
        std::memcpy(copy, label.data(), label.size());
        if (EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, copy, static_cast<int>(label.size())) <= 0) {
            OPENSSL_free(copy);
            throw std::runtime_error("RSA-OAEP setup failed");
        }
    }
}

} // namespace

size_t plaintext_limit(size_t modulus_bits) {
    const size_t k = modulus_bits / 8;
    const size_t h_len = 32;
    return k - 2 * h_len - 2;
}

bool check_plaintext_limit(size_t m_len, size_t modulus_bits) {
    return m_len <= plaintext_limit(modulus_bits);
}

std::vector<uint8_t> encrypt(const std::vector<uint8_t>& plaintext, EVP_PKEY* pub_key, const std::string& label) {
    const int bits = keymgmt::modulus_bits(pub_key);
    if (!check_plaintext_limit(plaintext.size(), static_cast<size_t>(bits))) {
        throw std::runtime_error("Plaintext exceeds RSA-OAEP limit");
    }

    CtxPtr ctx(EVP_PKEY_CTX_new(pub_key, nullptr), EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_encrypt_init(ctx.get()) <= 0) throw std::runtime_error("RSA-OAEP encryption failed");
    configure_oaep(ctx.get(), label);

    size_t out_len = 0;
    if (EVP_PKEY_encrypt(ctx.get(), nullptr, &out_len, plaintext.data(), plaintext.size()) <= 0) {
        throw std::runtime_error("RSA-OAEP encryption failed");
    }
    std::vector<uint8_t> out(out_len);
    if (EVP_PKEY_encrypt(ctx.get(), out.data(), &out_len, plaintext.data(), plaintext.size()) <= 0) {
        throw std::runtime_error("RSA-OAEP encryption failed");
    }
    out.resize(out_len);
    return out;
}

std::vector<uint8_t> decrypt(const std::vector<uint8_t>& ciphertext, EVP_PKEY* priv_key, const std::string& label) {
    CtxPtr ctx(EVP_PKEY_CTX_new(priv_key, nullptr), EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_decrypt_init(ctx.get()) <= 0) throw std::runtime_error("Decryption failed");
    try {
        configure_oaep(ctx.get(), label);
    } catch (...) {
        throw std::runtime_error("Decryption failed");
    }

    size_t out_len = 0;
    if (EVP_PKEY_decrypt(ctx.get(), nullptr, &out_len, ciphertext.data(), ciphertext.size()) <= 0) {
        throw std::runtime_error("Decryption failed");
    }
    std::vector<uint8_t> out(out_len);
    if (EVP_PKEY_decrypt(ctx.get(), out.data(), &out_len, ciphertext.data(), ciphertext.size()) <= 0) {
        throw std::runtime_error("Decryption failed");
    }
    out.resize(out_len);
    return out;
}

} // namespace rsa_oaep
