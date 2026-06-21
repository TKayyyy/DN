#include "sidecar.h"

#include "encoding.h"

#include <sstream>

namespace sidecar {

std::string defaultPathForCiphertext(const std::string& cipherPath) {
    return cipherPath + ".json";
}

bool save(const std::string& path, const Metadata& meta) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"alg\": \"" << encoding::jsonEscape(meta.alg) << "\",\n"
        << "  \"mode\": \"" << encoding::jsonEscape(meta.mode) << "\",\n"
        << "  \"iv\": \"" << encoding::toHex(meta.iv) << "\",\n"
        << "  \"aad\": \"" << encoding::toBase64(meta.aad) << "\",\n"
        << "  \"tag\": \"" << encoding::toHex(meta.tag) << "\",\n"
        << "  \"encode\": \"" << encoding::jsonEscape(meta.encode) << "\"\n"
        << "}\n";
    return encoding::writeTextFile(path, oss.str());
}

Metadata load(const std::string& path) {
    const auto raw = encoding::readFile(path);
    const std::string json(raw.begin(), raw.end());
    Metadata meta;
    meta.alg = encoding::jsonGetString(json, "alg");
    meta.mode = encoding::jsonGetString(json, "mode");
    const auto ivHex = encoding::jsonGetString(json, "iv");
    const auto tagHex = encoding::jsonGetString(json, "tag");
    const auto aadB64 = encoding::jsonGetString(json, "aad");
    meta.encode = encoding::jsonGetString(json, "encode", "raw");
    if (!ivHex.empty()) meta.iv = encoding::fromHex(ivHex);
    if (!tagHex.empty()) meta.tag = encoding::fromHex(tagHex);
    if (!aadB64.empty()) meta.aad = encoding::fromBase64(aadB64);
    return meta;
}

} // namespace sidecar
