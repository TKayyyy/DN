#include "hashtool/hashing_suite.h"
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/shake.h>
#include <cryptopp/hex.h>
#include <cryptopp/filters.h>
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <cctype>

// Helper: hash bất kỳ HashTransformation
static std::vector<uint8_t> run_hash(
    CryptoPP::HashTransformation& h,
    const uint8_t* data, size_t len)
{
    h.Update(data, len);
    std::vector<uint8_t> digest(h.DigestSize());
    h.Final(digest.data());
    return digest;
}

// Helper riêng cho SHAKE (XOF — output tùy độ dài)
static std::vector<uint8_t> run_shake128(
    const uint8_t* data, size_t len, size_t outlen)
{
    CryptoPP::SHAKE128 h;
    h.Update(data, len);
    std::vector<uint8_t> out(outlen);
    h.TruncatedFinal(out.data(), outlen);
    return out;
}

static std::vector<uint8_t> run_shake256(
    const uint8_t* data, size_t len, size_t outlen)
{
    CryptoPP::SHAKE256 h;
    h.Update(data, len);
    std::vector<uint8_t> out(outlen);
    h.TruncatedFinal(out.data(), outlen);
    return out;
}

std::vector<uint8_t> hash_buffer(
    const std::vector<uint8_t>& data,
    const HashOptions& opts)
{
    if ((opts.algo == HashAlgo::SHAKE128 || opts.algo == HashAlgo::SHAKE256) && opts.outlen == 0) {
        throw std::invalid_argument("SHAKE output length must be greater than 0");
    }

    const uint8_t* ptr = data.data();
    size_t len = data.size();

    switch (opts.algo) {
        case HashAlgo::SHA224:   { CryptoPP::SHA224 h; return run_hash(h, ptr, len); }
        case HashAlgo::SHA256:   { CryptoPP::SHA256 h; return run_hash(h, ptr, len); }
        case HashAlgo::SHA384:   { CryptoPP::SHA384 h; return run_hash(h, ptr, len); }
        case HashAlgo::SHA512:   { CryptoPP::SHA512 h; return run_hash(h, ptr, len); }
        case HashAlgo::SHA3_224: { CryptoPP::SHA3_224 h; return run_hash(h, ptr, len); }
        case HashAlgo::SHA3_256: { CryptoPP::SHA3_256 h; return run_hash(h, ptr, len); }
        case HashAlgo::SHA3_384: { CryptoPP::SHA3_384 h; return run_hash(h, ptr, len); }
        case HashAlgo::SHA3_512: { CryptoPP::SHA3_512 h; return run_hash(h, ptr, len); }
        case HashAlgo::SHAKE128: return run_shake128(ptr, len, opts.outlen);
        case HashAlgo::SHAKE256: return run_shake256(ptr, len, opts.outlen);
        default: throw std::invalid_argument("Unknown algorithm");
    }
}

// Streaming: đọc file từng chunk 64KB, không load hết vào RAM
std::vector<uint8_t> hash_file(
    const std::string& filepath,
    const HashOptions& opts)
{
    if ((opts.algo == HashAlgo::SHAKE128 || opts.algo == HashAlgo::SHAKE256) && opts.outlen == 0) {
        throw std::invalid_argument("SHAKE output length must be greater than 0");
    }

    std::ifstream f(filepath, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open file: " + filepath);

    const size_t CHUNK = 65536;
    std::vector<uint8_t> buf(CHUNK);

    // Cần dùng con trỏ tới HashTransformation base class
    // Tạo lambda riêng cho từng algo để tránh object slicing
    auto do_stream = [&](CryptoPP::HashTransformation& h) {
        while (f.read(reinterpret_cast<char*>(buf.data()), CHUNK) || f.gcount() > 0) {
            h.Update(buf.data(), f.gcount());
        }
        std::vector<uint8_t> digest(h.DigestSize());
        h.Final(digest.data());
        return digest;
    };

    switch (opts.algo) {
        case HashAlgo::SHA224:   { CryptoPP::SHA224 h;   return do_stream(h); }
        case HashAlgo::SHA256:   { CryptoPP::SHA256 h;   return do_stream(h); }
        case HashAlgo::SHA384:   { CryptoPP::SHA384 h;   return do_stream(h); }
        case HashAlgo::SHA512:   { CryptoPP::SHA512 h;   return do_stream(h); }
        case HashAlgo::SHA3_224: { CryptoPP::SHA3_224 h; return do_stream(h); }
        case HashAlgo::SHA3_256: { CryptoPP::SHA3_256 h; return do_stream(h); }
        case HashAlgo::SHA3_384: { CryptoPP::SHA3_384 h; return do_stream(h); }
        case HashAlgo::SHA3_512: { CryptoPP::SHA3_512 h; return do_stream(h); }
        case HashAlgo::SHAKE128: {
            // SHAKE streaming version
            CryptoPP::SHAKE128 h;
            while (f.read(reinterpret_cast<char*>(buf.data()), CHUNK) || f.gcount() > 0)
                h.Update(buf.data(), f.gcount());
            std::vector<uint8_t> out(opts.outlen);
            h.TruncatedFinal(out.data(), opts.outlen);
            return out;
        }
        case HashAlgo::SHAKE256: {
            CryptoPP::SHAKE256 h;
            while (f.read(reinterpret_cast<char*>(buf.data()), CHUNK) || f.gcount() > 0)
                h.Update(buf.data(), f.gcount());
            std::vector<uint8_t> out(opts.outlen);
            h.TruncatedFinal(out.data(), opts.outlen);
            return out;
        }
        default: throw std::invalid_argument("Unknown algorithm");
    }
}

std::string to_hex(const std::vector<uint8_t>& data) {
    std::string out;
    CryptoPP::HexEncoder encoder(new CryptoPP::StringSink(out), false); // false = lowercase
    encoder.Put(data.data(), data.size());
    encoder.MessageEnd();
    return out;
}

std::vector<uint8_t> from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("hex input must have even length");
    }
    for (unsigned char ch : hex) {
        if (!std::isxdigit(ch)) {
            throw std::invalid_argument("hex input contains non-hex character");
        }
    }

    std::string decoded;
    CryptoPP::HexDecoder decoder(new CryptoPP::StringSink(decoded));
    decoder.Put(reinterpret_cast<const uint8_t*>(hex.data()), hex.size());
    decoder.MessageEnd();
    return {decoded.begin(), decoded.end()};
}

HashAlgo parse_algo(const std::string& name) {
    std::string s = name;
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    if (s == "sha224")    return HashAlgo::SHA224;
    if (s == "sha256")    return HashAlgo::SHA256;
    if (s == "sha384")    return HashAlgo::SHA384;
    if (s == "sha512")    return HashAlgo::SHA512;
    if (s == "sha3-224" || s == "sha3_224") return HashAlgo::SHA3_224;
    if (s == "sha3-256" || s == "sha3_256") return HashAlgo::SHA3_256;
    if (s == "sha3-384" || s == "sha3_384") return HashAlgo::SHA3_384;
    if (s == "sha3-512" || s == "sha3_512") return HashAlgo::SHA3_512;
    if (s == "shake128")  return HashAlgo::SHAKE128;
    if (s == "shake256")  return HashAlgo::SHAKE256;
    throw std::invalid_argument("Unsupported algorithm: " + name);
}
