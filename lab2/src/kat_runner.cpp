#include "kat_runner.h"

#include "aes128.h"
#include "aes_ctr.h"
#include "encoding.h"
#include "file_io.h"

#include <algorithm>
#include <iostream>
#include <regex>
#include <string>

namespace kat_runner {
namespace {

template <size_t N>
std::array<uint8_t, N> to_array(const std::vector<uint8_t>& v, const std::string& label) {
    if (v.size() != N) throw std::runtime_error(label + " length mismatch");
    std::array<uint8_t, N> out{};
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

std::string field(const std::string& obj, const std::string& key) {
    return encoding::json_get_string(obj, key);
}

std::vector<uint8_t> ctr_process(const aes128::Block& key, const aes128::Block& iv, const std::vector<uint8_t>& in) {
    std::vector<uint8_t> out(in.size());
    aes_ctr::AesCtr ctr(key, iv);
    ctr.process(in.data(), out.data(), in.size());
    return out;
}

} // namespace

int run(const std::string& path) {
    const auto raw = file_io::read_all(path);
    const std::string json(raw.begin(), raw.end());
    const std::string algorithm = encoding::json_get_string(json, "algorithm");
    std::cout << "[KAT] " << algorithm << "\n";

    std::regex objRe("\\{[^{}]*\"id\"[^{}]*\\}");
    int pass = 0, fail = 0;
    for (auto it = std::sregex_iterator(json.begin(), json.end(), objRe); it != std::sregex_iterator(); ++it) {
        const std::string obj = it->str();
        const std::string id = field(obj, "id");
        try {
            const auto key = to_array<16>(encoding::from_hex(field(obj, "key")), "key");
            const auto pt = encoding::from_hex(field(obj, "plaintext"));
            const auto expected = encoding::from_hex(field(obj, "ciphertext"));
            std::vector<uint8_t> got;
            if (algorithm == "AES-128") {
                const auto block = to_array<16>(pt, "plaintext block");
                const auto ct = aes128::encrypt_block(block, key);
                got.assign(ct.begin(), ct.end());
            } else if (algorithm == "AES-128-CTR") {
                const auto iv = to_array<16>(encoding::from_hex(field(obj, "iv")), "iv");
                got = ctr_process(key, iv, pt);
            } else {
                throw std::runtime_error("unsupported KAT algorithm");
            }
            if (got == expected) {
                ++pass;
                std::cout << "  [PASS] " << id << "\n";
            } else {
                ++fail;
                std::cout << "  [FAIL] " << id << " expected=" << encoding::to_hex(expected)
                          << " got=" << encoding::to_hex(got) << "\n";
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
