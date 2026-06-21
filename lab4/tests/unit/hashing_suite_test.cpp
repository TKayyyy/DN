#include "hashtool/hashing_suite.h"

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

int failures = 0;

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << "\n";
        ++failures;
    }
}

template <typename Fn>
void require_throws(Fn fn, const std::string& message) {
    try {
        fn();
        std::cerr << "FAIL: " << message << "\n";
        ++failures;
    } catch (...) {
    }
}

} // namespace

int main() {
    std::vector<uint8_t> empty;
    HashOptions sha256;
    sha256.algo = HashAlgo::SHA256;
    require(to_hex(hash_buffer(empty, sha256)) ==
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855",
        "SHA-256 empty string KAT");

    require_throws([] { parse_algo("md5"); }, "MD5 must be rejected");
    require_throws([] { parse_algo("sha1"); }, "SHA-1 must be rejected");
    require_throws([] { parse_algo("garbage"); }, "unknown algorithm must be rejected");
    require_throws([] { from_hex("abc"); }, "odd-length hex must be rejected");
    require_throws([] { from_hex("zz"); }, "non-hex input must be rejected");

    std::vector<uint8_t> data = {0x61};
    HashOptions shake16;
    shake16.algo = HashAlgo::SHAKE128;
    shake16.outlen = 16;
    HashOptions shake32;
    shake32.algo = HashAlgo::SHAKE128;
    shake32.outlen = 32;
    auto d16 = hash_buffer(data, shake16);
    auto d32 = hash_buffer(data, shake32);
    require(d16.size() == 16, "SHAKE128 outlen 16");
    require(d32.size() == 32, "SHAKE128 outlen 32");
    require(std::equal(d16.begin(), d16.end(), d32.begin()), "SHAKE XOF prefix property");

    HashOptions bad_shake;
    bad_shake.algo = HashAlgo::SHAKE256;
    bad_shake.outlen = 0;
    require_throws([&] { hash_buffer(data, bad_shake); }, "SHAKE outlen 0 must be rejected");

    std::vector<uint8_t> test = {'t','e','s','t'};
    HashOptions sha512;
    sha512.algo = HashAlgo::SHA512;
    require(hash_buffer(test, sha256) != hash_buffer(test, sha512), "different algorithms differ");

    if (failures == 0) {
        std::cout << "All hashing suite tests passed\n";
    }
    return failures == 0 ? 0 : 1;
}
