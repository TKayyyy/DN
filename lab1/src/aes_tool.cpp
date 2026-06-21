#include "aes_tool.h"

#include <cryptopp/aes.h>
#include <cryptopp/ccm.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>
#include <cryptopp/modes.h>
#include <cryptopp/xts.h>

#include <algorithm>
#include <stdexcept>
#include <string>

namespace aes_tool {
namespace {

using Byte = CryptoPP::byte;

template <typename Enc>
std::vector<uint8_t> encryptStf(Enc& enc, const std::vector<uint8_t>& input,
                                CryptoPP::BlockPaddingSchemeDef::BlockPaddingScheme padding) {
    std::string output;
    CryptoPP::ArraySource(input.data(), input.size(), true,
        new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(output), padding));
    return std::vector<uint8_t>(output.begin(), output.end());
}

template <typename Dec>
std::vector<uint8_t> decryptStf(Dec& dec, const std::vector<uint8_t>& input,
                                CryptoPP::BlockPaddingSchemeDef::BlockPaddingScheme padding) {
    std::string output;
    CryptoPP::ArraySource(input.data(), input.size(), true,
        new CryptoPP::StreamTransformationFilter(dec, new CryptoPP::StringSink(output), padding));
    return std::vector<uint8_t>(output.begin(), output.end());
}

Result encryptGcm(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                  const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad) {
    CryptoPP::GCM<CryptoPP::AES>::Encryption enc;
    enc.SetKeyWithIV(reinterpret_cast<const Byte*>(key.data()), key.size(),
                     reinterpret_cast<const Byte*>(iv.data()), iv.size());
    std::string combined;
    CryptoPP::AuthenticatedEncryptionFilter ef(enc, new CryptoPP::StringSink(combined), false, TAG_SIZE);
    ef.ChannelPut(CryptoPP::AAD_CHANNEL, reinterpret_cast<const Byte*>(aad.data()), aad.size());
    ef.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);
    ef.ChannelPut(CryptoPP::DEFAULT_CHANNEL, reinterpret_cast<const Byte*>(plaintext.data()), plaintext.size());
    ef.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);
    if (combined.size() < TAG_SIZE) throw std::runtime_error("GCM output too short");
    Result r;
    r.data.assign(combined.begin(), combined.end() - TAG_SIZE);
    r.tag.assign(combined.end() - TAG_SIZE, combined.end());
    return r;
}

std::vector<uint8_t> decryptGcm(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                                const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& aad,
                                const std::vector<uint8_t>& tag) {
    CryptoPP::GCM<CryptoPP::AES>::Decryption dec;
    dec.SetKeyWithIV(reinterpret_cast<const Byte*>(key.data()), key.size(),
                     reinterpret_cast<const Byte*>(iv.data()), iv.size());
    std::string combined(ciphertext.begin(), ciphertext.end());
    combined.append(tag.begin(), tag.end());
    std::string recovered;
    CryptoPP::AuthenticatedDecryptionFilter df(dec, new CryptoPP::StringSink(recovered),
        CryptoPP::AuthenticatedDecryptionFilter::THROW_EXCEPTION, TAG_SIZE);
    df.ChannelPut(CryptoPP::AAD_CHANNEL, reinterpret_cast<const Byte*>(aad.data()), aad.size());
    df.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);
    df.ChannelPut(CryptoPP::DEFAULT_CHANNEL, reinterpret_cast<const Byte*>(combined.data()), combined.size());
    df.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);
    return std::vector<uint8_t>(recovered.begin(), recovered.end());
}

Result encryptCcm(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                  const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad) {
    CryptoPP::CCM<CryptoPP::AES, TAG_SIZE>::Encryption enc;
    enc.SetKeyWithIV(reinterpret_cast<const Byte*>(key.data()), key.size(),
                     reinterpret_cast<const Byte*>(iv.data()), iv.size());
    enc.SpecifyDataLengths(aad.size(), plaintext.size(), 0);
    std::string combined;
    CryptoPP::AuthenticatedEncryptionFilter ef(enc, new CryptoPP::StringSink(combined), false, TAG_SIZE);
    ef.ChannelPut(CryptoPP::AAD_CHANNEL, reinterpret_cast<const Byte*>(aad.data()), aad.size());
    ef.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);
    ef.ChannelPut(CryptoPP::DEFAULT_CHANNEL, reinterpret_cast<const Byte*>(plaintext.data()), plaintext.size());
    ef.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);
    Result r;
    r.data.assign(combined.begin(), combined.end() - TAG_SIZE);
    r.tag.assign(combined.end() - TAG_SIZE, combined.end());
    return r;
}

std::vector<uint8_t> decryptCcm(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                                const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& aad,
                                const std::vector<uint8_t>& tag) {
    CryptoPP::CCM<CryptoPP::AES, TAG_SIZE>::Decryption dec;
    dec.SetKeyWithIV(reinterpret_cast<const Byte*>(key.data()), key.size(),
                     reinterpret_cast<const Byte*>(iv.data()), iv.size());
    dec.SpecifyDataLengths(aad.size(), ciphertext.size(), 0);
    std::string combined(ciphertext.begin(), ciphertext.end());
    combined.append(tag.begin(), tag.end());
    std::string recovered;
    CryptoPP::AuthenticatedDecryptionFilter df(dec, new CryptoPP::StringSink(recovered),
        CryptoPP::AuthenticatedDecryptionFilter::THROW_EXCEPTION, TAG_SIZE);
    df.ChannelPut(CryptoPP::AAD_CHANNEL, reinterpret_cast<const Byte*>(aad.data()), aad.size());
    df.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);
    df.ChannelPut(CryptoPP::DEFAULT_CHANNEL, reinterpret_cast<const Byte*>(combined.data()), combined.size());
    df.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);
    return std::vector<uint8_t>(recovered.begin(), recovered.end());
}

} // namespace

Mode parseMode(const std::string& mode) {
    if (mode == "ecb") return Mode::ECB;
    if (mode == "cbc") return Mode::CBC;
    if (mode == "ofb") return Mode::OFB;
    if (mode == "cfb") return Mode::CFB;
    if (mode == "ctr") return Mode::CTR;
    if (mode == "xts") return Mode::XTS;
    if (mode == "ccm") return Mode::CCM;
    if (mode == "gcm") return Mode::GCM;
    throw std::invalid_argument("unsupported mode: " + mode);
}

std::string modeName(Mode mode) {
    switch (mode) {
        case Mode::ECB: return "ecb";
        case Mode::CBC: return "cbc";
        case Mode::OFB: return "ofb";
        case Mode::CFB: return "cfb";
        case Mode::CTR: return "ctr";
        case Mode::XTS: return "xts";
        case Mode::CCM: return "ccm";
        case Mode::GCM: return "gcm";
    }
    return "unknown";
}

bool needsIv(Mode mode) { return mode != Mode::ECB; }
bool isAead(Mode mode) { return mode == Mode::GCM || mode == Mode::CCM; }
bool isNonceSensitive(Mode mode) { return mode == Mode::CTR || mode == Mode::GCM || mode == Mode::CCM; }

size_t expectedIvLen(Mode mode) {
    switch (mode) {
        case Mode::GCM: return 12;
        case Mode::CCM: return 12;
        case Mode::ECB: return 0;
        default: return 16;
    }
}

Result encrypt(Mode mode, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
               const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad) {
    Result r;
    switch (mode) {
        case Mode::ECB: {
            CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size());
            r.data = encryptStf(enc, plaintext, CryptoPP::StreamTransformationFilter::PKCS_PADDING);
            return r;
        }
        case Mode::CBC: {
            CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size(), iv.data());
            r.data = encryptStf(enc, plaintext, CryptoPP::StreamTransformationFilter::PKCS_PADDING);
            return r;
        }
        case Mode::OFB: {
            CryptoPP::OFB_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size(), iv.data());
            r.data = encryptStf(enc, plaintext, CryptoPP::StreamTransformationFilter::NO_PADDING);
            return r;
        }
        case Mode::CFB: {
            CryptoPP::CFB_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size(), iv.data());
            r.data = encryptStf(enc, plaintext, CryptoPP::StreamTransformationFilter::NO_PADDING);
            return r;
        }
        case Mode::CTR: {
            CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size(), iv.data());
            r.data = encryptStf(enc, plaintext, CryptoPP::StreamTransformationFilter::NO_PADDING);
            return r;
        }
        case Mode::XTS: {
            CryptoPP::XTS_Mode<CryptoPP::AES>::Encryption enc;
            enc.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
            r.data = encryptStf(enc, plaintext, CryptoPP::StreamTransformationFilter::NO_PADDING);
            return r;
        }
        case Mode::GCM: return encryptGcm(key, iv, plaintext, aad);
        case Mode::CCM: return encryptCcm(key, iv, plaintext, aad);
    }
    throw std::invalid_argument("unsupported mode");
}

std::vector<uint8_t> decrypt(Mode mode, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                             const std::vector<uint8_t>& ciphertext,
                             const std::vector<uint8_t>& aad,
                             const std::vector<uint8_t>& tag) {
    switch (mode) {
        case Mode::ECB: {
            CryptoPP::ECB_Mode<CryptoPP::AES>::Decryption dec(key.data(), key.size());
            return decryptStf(dec, ciphertext, CryptoPP::StreamTransformationFilter::PKCS_PADDING);
        }
        case Mode::CBC: {
            CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption dec(key.data(), key.size(), iv.data());
            return decryptStf(dec, ciphertext, CryptoPP::StreamTransformationFilter::PKCS_PADDING);
        }
        case Mode::OFB: {
            CryptoPP::OFB_Mode<CryptoPP::AES>::Decryption dec(key.data(), key.size(), iv.data());
            return decryptStf(dec, ciphertext, CryptoPP::StreamTransformationFilter::NO_PADDING);
        }
        case Mode::CFB: {
            CryptoPP::CFB_Mode<CryptoPP::AES>::Decryption dec(key.data(), key.size(), iv.data());
            return decryptStf(dec, ciphertext, CryptoPP::StreamTransformationFilter::NO_PADDING);
        }
        case Mode::CTR: {
            CryptoPP::CTR_Mode<CryptoPP::AES>::Decryption dec(key.data(), key.size(), iv.data());
            return decryptStf(dec, ciphertext, CryptoPP::StreamTransformationFilter::NO_PADDING);
        }
        case Mode::XTS: {
            CryptoPP::XTS_Mode<CryptoPP::AES>::Decryption dec;
            dec.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
            return decryptStf(dec, ciphertext, CryptoPP::StreamTransformationFilter::NO_PADDING);
        }
        case Mode::GCM: return decryptGcm(key, iv, ciphertext, aad, tag);
        case Mode::CCM: return decryptCcm(key, iv, ciphertext, aad, tag);
    }
    throw std::invalid_argument("unsupported mode");
}

} // namespace aes_tool
