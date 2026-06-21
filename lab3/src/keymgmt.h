#pragma once

#include <memory>
#include <openssl/evp.h>
#include <string>

namespace keymgmt {

using PKeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

struct RSAKeyPair {
    PKeyPtr public_key;
    PKeyPtr private_key;
    RSAKeyPair() : public_key(nullptr, EVP_PKEY_free), private_key(nullptr, EVP_PKEY_free) {}
};

RSAKeyPair generate_key_pair(int bits);
PKeyPtr load_public_key_pem(const std::string& path);
PKeyPtr load_private_key_pem(const std::string& path);
void save_public_key_pem(EVP_PKEY* key, const std::string& path);
void save_private_key_pem(EVP_PKEY* key, const std::string& path);
void save_public_key_der(EVP_PKEY* key, const std::string& path);
void save_private_key_der(EVP_PKEY* key, const std::string& path);
void save_key_metadata(int bits, const std::string& path);
int modulus_bits(EVP_PKEY* key);
void save_keypair_all(EVP_PKEY* key, int bits, const std::string& pub_path, const std::string& priv_path);

} // namespace keymgmt
