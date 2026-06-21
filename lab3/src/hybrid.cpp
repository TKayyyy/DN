#include "hybrid.h"

#include "encoding.h"
#include "keymgmt.h"
#include "rsa_oaep.h"
#include "utils.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sstream>
#include <stdexcept>

namespace hybrid {

namespace {

std::vector<uint8_t> aes_gcm_encrypt(const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& key,
                                     const std::vector<uint8_t>& iv, std::vector<uint8_t>& tag) {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("AES-GCM encryption failed");
    std::vector<uint8_t> ciphertext(plaintext.size() + 16);
    int len = 0;
    int total = 0;
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()) != 1 ||
        EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &len, plaintext.data(), static_cast<int>(plaintext.size())) != 1) {
        throw std::runtime_error("AES-GCM encryption failed");
    }
    total = len;
    if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + total, &len) != 1) throw std::runtime_error("AES-GCM encryption failed");
    total += len;
    ciphertext.resize(static_cast<size_t>(total));
    tag.resize(16);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) != 1) throw std::runtime_error("AES-GCM encryption failed");
    return ciphertext;
}

std::vector<uint8_t> aes_gcm_decrypt(const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& key,
                                     const std::vector<uint8_t>& iv, const std::vector<uint8_t>& tag) {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("Authentication tag verification failed");
    std::vector<uint8_t> plaintext(ciphertext.size());
    int len = 0;
    int total = 0;
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()) != 1 ||
        EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len, ciphertext.data(), static_cast<int>(ciphertext.size())) != 1) {
        throw std::runtime_error("Authentication tag verification failed");
    }
    total = len;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), const_cast<uint8_t*>(tag.data())) != 1 ||
        EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + total, &len) != 1) {
        throw std::runtime_error("Authentication tag verification failed");
    }
    total += len;
    plaintext.resize(static_cast<size_t>(total));
    return plaintext;
}

uint32_t read_le32(const std::vector<uint8_t>& data) {
    if (data.size() < 4) throw std::runtime_error("Invalid envelope format");
    return static_cast<uint32_t>(data[0]) |
           (static_cast<uint32_t>(data[1]) << 8) |
           (static_cast<uint32_t>(data[2]) << 16) |
           (static_cast<uint32_t>(data[3]) << 24);
}

void append_le32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
}

} // namespace

EnvelopeHeader parse_header(const std::string& json) {
    try {
        EnvelopeHeader h;
        h.mode = encoding::json_get_string(json, "mode");
        h.rsa_modulus = encoding::json_get_int(json, "rsa_modulus");
        h.hash = encoding::json_get_string(json, "hash");
        h.wrapped_key = encoding::base64_decode(encoding::json_get_string(json, "wrapped_key"));
        h.iv = encoding::base64_decode(encoding::json_get_string(json, "iv"));
        h.tag = encoding::base64_decode(encoding::json_get_string(json, "tag"));
        if (h.mode != "RSA-OAEP-AES-GCM" || h.hash != "SHA-256" || h.iv.size() != 12 || h.tag.size() != 16 || h.wrapped_key.empty()) {
            throw std::runtime_error("Invalid envelope format");
        }
        return h;
    } catch (const std::runtime_error& ex) {
        const std::string msg = ex.what();
        if (msg.rfind("Missing required field:", 0) == 0) throw;
        throw std::runtime_error("Invalid envelope format");
    }
}

std::vector<uint8_t> encrypt_to_bytes(const std::vector<uint8_t>& plaintext, EVP_PKEY* pub_key, const std::string& label) {
    const auto aes_key = utils::random_bytes(32);
    const auto iv = utils::random_bytes(12);
    std::vector<uint8_t> tag;
    auto payload = aes_gcm_encrypt(plaintext, aes_key, iv, tag);
    auto wrapped = rsa_oaep::encrypt(aes_key, pub_key, label);

    std::ostringstream json;
    json << "{"
         << "\"mode\":\"RSA-OAEP-AES-GCM\","
         << "\"rsa_modulus\":" << keymgmt::modulus_bits(pub_key) << ","
         << "\"hash\":\"SHA-256\","
         << "\"wrapped_key\":\"" << encoding::base64_encode(wrapped) << "\","
         << "\"iv\":\"" << encoding::base64_encode(iv) << "\","
         << "\"tag\":\"" << encoding::base64_encode(tag) << "\""
         << "}";

    const auto header = json.str();
    if (header.size() > 0xffffffffu) throw std::runtime_error("Invalid envelope format");
    std::vector<uint8_t> out;
    append_le32(out, static_cast<uint32_t>(header.size()));
    out.insert(out.end(), header.begin(), header.end());
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::vector<uint8_t> decrypt_from_bytes(const std::vector<uint8_t>& envelope, EVP_PKEY* priv_key, const std::string& label) {
    if (envelope.empty()) throw std::runtime_error("Invalid input: empty file");
    const uint32_t header_len = read_le32(envelope);
    if (header_len == 0 || envelope.size() < 4ull + header_len) throw std::runtime_error("Invalid envelope format");
    const std::string header_json(envelope.begin() + 4, envelope.begin() + 4 + header_len);
    const auto h = parse_header(header_json);
    std::vector<uint8_t> payload(envelope.begin() + 4 + header_len, envelope.end());
    const auto aes_key = rsa_oaep::decrypt(h.wrapped_key, priv_key, label);
    if (aes_key.size() != 32) throw std::runtime_error("Decryption failed");
    return aes_gcm_decrypt(payload, aes_key, h.iv, h.tag);
}

void encrypt_to_file(const std::vector<uint8_t>& plaintext, EVP_PKEY* pub_key, const std::string& output_path, const std::string& label) {
    utils::write_file(output_path, encrypt_to_bytes(plaintext, pub_key, label));
}

std::vector<uint8_t> decrypt_from_file(const std::string& input_path, EVP_PKEY* priv_key, const std::string& label) {
    return decrypt_from_bytes(utils::read_file(input_path), priv_key, label);
}

bool looks_like_envelope(const std::vector<uint8_t>& data) {
    if (data.size() < 4) return false;
    const uint32_t header_len = read_le32(data);
    if (header_len == 0 || header_len > 1024 * 1024 || data.size() < 4ull + header_len) return false;
    const std::string header(data.begin() + 4, data.begin() + 4 + header_len);
    return header.find("\"mode\"") != std::string::npos && header.find("RSA-OAEP-AES-GCM") != std::string::npos;
}

std::vector<uint8_t> aes_gcm_encrypt_for_bench(const std::vector<uint8_t>& plaintext) {
    auto key = utils::random_bytes(32);
    auto iv = utils::random_bytes(12);
    std::vector<uint8_t> tag;
    return aes_gcm_encrypt(plaintext, key, iv, tag);
}

std::vector<uint8_t> aes_ctr_hmac_encrypt_for_bench(const std::vector<uint8_t>& plaintext) {
    const auto enc_key = utils::random_bytes(32);
    const auto mac_key = utils::random_bytes(32);
    const auto iv = utils::random_bytes(16);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("AES-CTR+HMAC encryption failed");
    std::vector<uint8_t> ciphertext(plaintext.size() + 16);
    int len = 0;
    int total = 0;
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, enc_key.data(), iv.data()) != 1 ||
        EVP_EncryptUpdate(ctx.get(), ciphertext.data(), &len, plaintext.data(), static_cast<int>(plaintext.size())) != 1) {
        throw std::runtime_error("AES-CTR+HMAC encryption failed");
    }
    total = len;
    if (EVP_EncryptFinal_ex(ctx.get(), ciphertext.data() + total, &len) != 1) {
        throw std::runtime_error("AES-CTR+HMAC encryption failed");
    }
    total += len;
    ciphertext.resize(static_cast<size_t>(total));

    std::vector<uint8_t> mac_input;
    mac_input.reserve(iv.size() + ciphertext.size());
    mac_input.insert(mac_input.end(), iv.begin(), iv.end());
    mac_input.insert(mac_input.end(), ciphertext.begin(), ciphertext.end());
    unsigned int tag_len = 0;
    std::vector<uint8_t> tag(EVP_MAX_MD_SIZE);
    if (!HMAC(EVP_sha256(), mac_key.data(), static_cast<int>(mac_key.size()),
              mac_input.data(), mac_input.size(), tag.data(), &tag_len)) {
        throw std::runtime_error("AES-CTR+HMAC encryption failed");
    }
    tag.resize(tag_len);

    std::vector<uint8_t> out;
    out.reserve(iv.size() + ciphertext.size() + tag.size());
    out.insert(out.end(), iv.begin(), iv.end());
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

} // namespace hybrid
