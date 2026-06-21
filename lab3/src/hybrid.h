#pragma once

#include <cstdint>
#include <openssl/evp.h>
#include <string>
#include <vector>

namespace hybrid {

struct EnvelopeHeader {
    std::string mode;
    int rsa_modulus;
    std::string hash;
    std::vector<uint8_t> wrapped_key;
    std::vector<uint8_t> iv;
    std::vector<uint8_t> tag;
};

std::vector<uint8_t> encrypt_to_bytes(const std::vector<uint8_t>& plaintext, EVP_PKEY* pub_key, const std::string& label = "");
std::vector<uint8_t> decrypt_from_bytes(const std::vector<uint8_t>& envelope, EVP_PKEY* priv_key, const std::string& label = "");
void encrypt_to_file(const std::vector<uint8_t>& plaintext, EVP_PKEY* pub_key, const std::string& output_path, const std::string& label = "");
std::vector<uint8_t> decrypt_from_file(const std::string& input_path, EVP_PKEY* priv_key, const std::string& label = "");
bool looks_like_envelope(const std::vector<uint8_t>& data);
EnvelopeHeader parse_header(const std::string& json);
std::vector<uint8_t> aes_gcm_encrypt_for_bench(const std::vector<uint8_t>& plaintext);
std::vector<uint8_t> aes_ctr_hmac_encrypt_for_bench(const std::vector<uint8_t>& plaintext);

} // namespace hybrid
