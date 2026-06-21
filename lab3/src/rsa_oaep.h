#pragma once

#include <cstdint>
#include <openssl/evp.h>
#include <string>
#include <vector>

namespace rsa_oaep {

bool check_plaintext_limit(size_t m_len, size_t modulus_bits);
size_t plaintext_limit(size_t modulus_bits);
std::vector<uint8_t> encrypt(const std::vector<uint8_t>& plaintext, EVP_PKEY* pub_key, const std::string& label = "");
std::vector<uint8_t> decrypt(const std::vector<uint8_t>& ciphertext, EVP_PKEY* priv_key, const std::string& label = "");

} // namespace rsa_oaep
