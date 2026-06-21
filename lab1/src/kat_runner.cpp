#include "kat_runner.h"

#include "aes_tool.h"
#include "encoding.h"

#include <cryptopp/aes.h>
#include <cryptopp/ccm.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>
#include <cryptopp/modes.h>

#include <iostream>
#include <cctype>
#include <regex>
#include <string>

namespace kat_runner {
namespace {

std::string field(const std::string& block, const std::string& key) {
    return encoding::jsonGetString(block, key);
}

std::vector<uint8_t> encryptNoPadding(aes_tool::Mode mode, const std::vector<uint8_t>& key,
                                      const std::vector<uint8_t>& iv,
                                      const std::vector<uint8_t>& pt) {
    std::string out;
    switch (mode) {
        case aes_tool::Mode::ECB: {
            CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size());
            CryptoPP::ArraySource(pt.data(), pt.size(), true,
                new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(out),
                    CryptoPP::StreamTransformationFilter::NO_PADDING));
            break;
        }
        case aes_tool::Mode::CBC: {
            CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size(), iv.data());
            CryptoPP::ArraySource(pt.data(), pt.size(), true,
                new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(out),
                    CryptoPP::StreamTransformationFilter::NO_PADDING));
            break;
        }
        case aes_tool::Mode::CFB: {
            CryptoPP::CFB_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size(), iv.data());
            CryptoPP::ArraySource(pt.data(), pt.size(), true,
                new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(out),
                    CryptoPP::StreamTransformationFilter::NO_PADDING));
            break;
        }
        case aes_tool::Mode::OFB: {
            CryptoPP::OFB_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size(), iv.data());
            CryptoPP::ArraySource(pt.data(), pt.size(), true,
                new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(out),
                    CryptoPP::StreamTransformationFilter::NO_PADDING));
            break;
        }
        case aes_tool::Mode::CTR: {
            CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption enc(key.data(), key.size(), iv.data());
            CryptoPP::ArraySource(pt.data(), pt.size(), true,
                new CryptoPP::StreamTransformationFilter(enc, new CryptoPP::StringSink(out),
                    CryptoPP::StreamTransformationFilter::NO_PADDING));
            break;
        }
        default: return aes_tool::encrypt(mode, key, iv, pt, {}).data;
    }
    return std::vector<uint8_t>(out.begin(), out.end());
}

struct AeadKatResult {
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> tag;
};

AeadKatResult splitCombined(const std::string& combined, size_t tagLen) {
    if (combined.size() < tagLen) throw std::runtime_error("AEAD output too short");
    AeadKatResult result;
    result.ciphertext.assign(combined.begin(), combined.end() - tagLen);
    result.tag.assign(combined.end() - tagLen, combined.end());
    return result;
}

AeadKatResult encryptGcmKat(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                            const std::vector<uint8_t>& pt, const std::vector<uint8_t>& aad,
                            size_t tagLen) {
    CryptoPP::GCM<CryptoPP::AES>::Encryption enc;
    enc.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
    std::string combined;
    CryptoPP::AuthenticatedEncryptionFilter ef(enc, new CryptoPP::StringSink(combined), false, static_cast<int>(tagLen));
    ef.ChannelPut(CryptoPP::AAD_CHANNEL, aad.data(), aad.size());
    ef.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);
    ef.ChannelPut(CryptoPP::DEFAULT_CHANNEL, pt.data(), pt.size());
    ef.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);
    return splitCombined(combined, tagLen);
}

template <int TagLen>
AeadKatResult encryptCcmKatLen(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                               const std::vector<uint8_t>& pt, const std::vector<uint8_t>& aad) {
    typename CryptoPP::CCM<CryptoPP::AES, TagLen>::Encryption enc;
    enc.SetKeyWithIV(key.data(), key.size(), iv.data(), iv.size());
    enc.SpecifyDataLengths(aad.size(), pt.size(), 0);
    std::string combined;
    CryptoPP::AuthenticatedEncryptionFilter ef(enc, new CryptoPP::StringSink(combined), false, TagLen);
    ef.ChannelPut(CryptoPP::AAD_CHANNEL, aad.data(), aad.size());
    ef.ChannelMessageEnd(CryptoPP::AAD_CHANNEL);
    ef.ChannelPut(CryptoPP::DEFAULT_CHANNEL, pt.data(), pt.size());
    ef.ChannelMessageEnd(CryptoPP::DEFAULT_CHANNEL);
    return splitCombined(combined, TagLen);
}

AeadKatResult encryptCcmKat(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                            const std::vector<uint8_t>& pt, const std::vector<uint8_t>& aad,
                            size_t tagLen) {
    switch (tagLen) {
        case 4: return encryptCcmKatLen<4>(key, iv, pt, aad);
        case 6: return encryptCcmKatLen<6>(key, iv, pt, aad);
        case 8: return encryptCcmKatLen<8>(key, iv, pt, aad);
        case 10: return encryptCcmKatLen<10>(key, iv, pt, aad);
        case 12: return encryptCcmKatLen<12>(key, iv, pt, aad);
        case 14: return encryptCcmKatLen<14>(key, iv, pt, aad);
        case 16: return encryptCcmKatLen<16>(key, iv, pt, aad);
        default: throw std::invalid_argument("unsupported CCM tag length in KAT");
    }
}

AeadKatResult encryptAeadKat(aes_tool::Mode mode, const std::vector<uint8_t>& key,
                             const std::vector<uint8_t>& iv, const std::vector<uint8_t>& pt,
                             const std::vector<uint8_t>& aad, size_t tagLen) {
    if (mode == aes_tool::Mode::GCM) return encryptGcmKat(key, iv, pt, aad, tagLen);
    if (mode == aes_tool::Mode::CCM) return encryptCcmKat(key, iv, pt, aad, tagLen);
    throw std::invalid_argument("AEAD KAT used with non-AEAD mode");
}

} // namespace

int runKatFile(const std::string& path) {
    const auto raw = encoding::readFile(path);
    const std::string json(raw.begin(), raw.end());
    const std::string algorithm = encoding::jsonGetString(json, "algorithm");
    const std::string modeText = algorithm.substr(algorithm.find_last_of('-') + 1);
    std::string modeLower;
    for (char c : modeText) modeLower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    const auto mode = aes_tool::parseMode(modeLower);

    std::regex objRe("\\{[^{}]*\"id\"[^{}]*\\}");
    auto begin = std::sregex_iterator(json.begin(), json.end(), objRe);
    auto end = std::sregex_iterator();
    int pass = 0;
    int fail = 0;
    std::cout << "[KAT] " << algorithm << "\n";
    for (auto it = begin; it != end; ++it) {
        const std::string block = it->str();
        const auto id = field(block, "id");
        try {
            const auto key = encoding::fromHex(field(block, "key"));
            const auto iv = encoding::fromHex(field(block, "iv"));
            const auto pt = encoding::fromHex(field(block, "plaintext"));
            const auto expected = encoding::fromHex(field(block, "ciphertext"));
            const auto aadHex = field(block, "aad");
            const auto tagHex = field(block, "tag");
            const auto aad = aadHex.empty() ? std::vector<uint8_t>{} : encoding::fromHex(aadHex);
            bool ok = false;
            std::vector<uint8_t> resultData;
            if (tagHex.empty()) {
                resultData = encryptNoPadding(mode, key, iv, pt);
                ok = resultData == expected;
            } else {
                const auto expectedTag = encoding::fromHex(tagHex);
                const auto result = encryptAeadKat(mode, key, iv, pt, aad, expectedTag.size());
                resultData = result.ciphertext;
                ok = result.ciphertext == expected && result.tag == expectedTag;
            }
            if (ok) {
                ++pass;
                std::cout << "  [PASS] " << id << "\n";
            } else {
                ++fail;
                std::cout << "  [FAIL] " << id << " expected=" << encoding::toHex(expected)
                          << " got=" << encoding::toHex(resultData) << "\n";
            }
        } catch (const std::exception& ex) {
            ++fail;
            std::cout << "  [FAIL] " << id << " error=" << ex.what() << "\n";
        }
    }
    std::cout << "Summary: " << pass << " PASS, " << fail << " FAIL\n";
    return fail == 0 ? 0 : 1;
}

} // namespace kat_runner
