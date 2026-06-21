#include "hashtool/hashing_kat_runner.h"
#include "hashtool/hashing_suite.h"
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <sstream>
#include <stdexcept>

// Parser JSON thủ công (không cần thư viện ngoài)
// Format mỗi test: {"algo":"sha256","msg":"hex...","md":"hex..."}
struct KatCase {
    std::string algo;
    std::string msg_hex;   // "" nếu empty message
    std::string expected;
    size_t outlen = 32;
};

static std::string extract(const std::string& line, const std::string& key) {
    auto pos = line.find("\"" + key + "\"");
    if (pos == std::string::npos) return "";
    auto colon = line.find(':', pos);
    if (colon == std::string::npos) {
        throw std::runtime_error("malformed KAT line: missing ':' for key " + key);
    }
    auto q1 = line.find('"', colon);
    if (q1 == std::string::npos) {
        throw std::runtime_error("malformed KAT line: missing opening quote for key " + key);
    }
    auto q2 = line.find('"', q1 + 1);
    if (q2 == std::string::npos) {
        throw std::runtime_error("malformed KAT line: missing closing quote for key " + key);
    }
    return line.substr(q1 + 1, q2 - q1 - 1);
}

bool run_kat(const std::string& json_path) {
    std::ifstream f(json_path);
    if (!f) {
        std::cerr << "Cannot open KAT file: " << json_path << "\n";
        return false;
    }

    int total = 0, passed = 0;
    std::string line;
    while (std::getline(f, line)) {
        if (line.find("algo") == std::string::npos) continue;

        ++total;
        try {
            KatCase tc;
            tc.algo     = extract(line, "algo");
            tc.msg_hex  = extract(line, "msg");
            tc.expected = extract(line, "md");

            std::string outlen_s = extract(line, "outlen");
            if (!outlen_s.empty()) tc.outlen = std::stoull(outlen_s);

            if (tc.algo.empty() || tc.expected.empty()) {
                throw std::runtime_error("missing required algo or md field");
            }

            HashOptions opts;
            opts.algo = parse_algo(tc.algo);
            opts.outlen = tc.outlen;

            std::vector<uint8_t> msg;
            if (!tc.msg_hex.empty()) msg = from_hex(tc.msg_hex);

            std::string got_hex = to_hex(hash_buffer(msg, opts));
            if (got_hex == tc.expected) {
                std::cout << "PASS  [" << tc.algo << "]\n";
                ++passed;
            } else {
                std::cout << "FAIL  [" << tc.algo << "]\n"
                          << "  expected: " << tc.expected << "\n"
                          << "  got:      " << got_hex << "\n";
            }
        } catch (const std::exception& e) {
            std::cout << "FAIL  [line " << total << "] " << e.what() << "\n";
        }
    }

    std::cout << "\n=== KAT Summary: " << passed << "/" << total << " passed ===\n";
    return total > 0 && passed == total;
}
