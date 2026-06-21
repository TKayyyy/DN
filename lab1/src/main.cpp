#include "aes_tool.h"
#include "encoding.h"
#include "iv_manager.h"
#include "kat_runner.h"
#include "misuse_guard.h"
#include "sidecar.h"

#include <cryptopp/osrng.h>

#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

struct Args {
    std::string command;
    std::map<std::string, std::string> opts;
    bool allowEcb = false;
    bool aead = false;
    bool verbose = false;
};

Args parse(int argc, char** argv) {
    Args args;
    if (argc < 2) return args;
    args.command = argv[1];
    if (args.command == "--kat") {
        if (argc < 3) throw std::invalid_argument("--kat requires file");
        args.opts["kat"] = argv[2];
        return args;
    }
    for (int i = 2; i < argc; ++i) {
        std::string key = argv[i];
        if (key == "--allow-ecb") {
            args.allowEcb = true;
        } else if (key == "--aead") {
            args.aead = true;
        } else if (key == "--xts") {
            args.opts["xts"] = "true";
        } else if (key == "--verbose") {
            args.verbose = true;
        } else if (key == "--kat") {
            args.command = "--kat";
            if (i + 1 >= argc) throw std::invalid_argument("--kat requires file");
            args.opts["kat"] = argv[++i];
        } else {
            if (key.rfind("--", 0) != 0) throw std::invalid_argument("Unexpected argument: " + key);
            if (i + 1 >= argc) throw std::invalid_argument("Missing value for " + key);
            args.opts[key.substr(2)] = argv[++i];
        }
    }
    return args;
}

std::string get(const Args& args, const std::string& key, const std::string& fallback = "") {
    auto it = args.opts.find(key);
    return it == args.opts.end() ? fallback : it->second;
}

std::string require(const Args& args, const std::string& key) {
    auto value = get(args, key);
    if (value.empty()) throw std::invalid_argument("Missing required option --" + key);
    return value;
}

std::vector<uint8_t> loadKey(const Args& args) {
    if (!get(args, "key-hex").empty()) return encoding::fromHex(get(args, "key-hex"));
    return encoding::readFile(require(args, "key"));
}

std::vector<uint8_t> loadInput(const Args& args) {
    const auto text = get(args, "text");
    if (!text.empty()) return std::vector<uint8_t>(text.begin(), text.end());
    return encoding::readFile(require(args, "in"));
}

std::vector<uint8_t> loadAad(const Args& args, const sidecar::Metadata* meta = nullptr) {
    if (!get(args, "aad-text").empty()) {
        const auto s = get(args, "aad-text");
        return std::vector<uint8_t>(s.begin(), s.end());
    }
    if (!get(args, "aad").empty()) return encoding::readFile(get(args, "aad"));
    return meta ? meta->aad : std::vector<uint8_t>{};
}

void usage() {
    std::cout
        << "Usage:\n"
        << "  aestool <command> [--in INFILE | --text TEXT] [--out OUTFILE]\n"
        << "                    [--key KEYFILE | --key-hex HEX] [--iv IV_HEX | --nonce NONCE_HEX]\n"
        << "                    [--mode MODE] [--aead] [--aad AADFILE | --aad-text TEXT]\n"
        << "                    [--encode raw|hex|base64] [--allow-ecb] [--verbose]\n"
        << "                    [--kat PATH] [--help]\n"
        << "\n"
        << "Commands:\n"
        << "  keygen        Generate an AES key file.\n"
        << "                Usage: aestool keygen --out key.bin [--xts]\n"
        << "\n"
        << "  encrypt       Encrypt file input or inline UTF-8 text.\n"
        << "\n"
        << "  decrypt       Decrypt a ciphertext file.\n"
        << "\n"
        << "  --kat PATH    Run a JSON known-answer-test file.\n"
        << "                Example: aestool --kat tests/vectors/nist_cbc.json\n"
        << "\n"
        << "Modes:\n"
        << "  Block modes:   ecb  cbc\n"
        << "  Stream modes:  ofb  cfb  ctr\n"
        << "  Disk mode:     xts\n"
        << "  AEAD modes:    ccm  gcm    (must add --aead)\n"
        << "\n"
        << "Input and output:\n"
        << "  --in FILE      Read plaintext/ciphertext from a file.\n"
        << "  --text TEXT    Encrypt inline UTF-8 text instead of --in.\n"
        << "  --out FILE     Write output to a file.\n"
        << "  --encode ...   Output encoding: raw, hex, or base64. Default: raw.\n"
        << "\n"
        << "Keys and IV/nonce:\n"
        << "  --key FILE     Read key bytes from a key file.\n"
        << "  --key-hex HEX  Read key from a hex string.\n"
        << "  --iv IV_HEX    Use a hex IV/nonce/tweak. If omitted, one is generated.\n"
        << "  --xts          With keygen, create a 64-byte XTS key.\n"
        << "\n"
        << "Security options:\n"
        << "  --aead         Required for ccm and gcm to enable tag verification.\n"
        << "  --aad FILE     Authenticated data file for AEAD modes.\n"
        << "  --aad-text TXT Authenticated data text for AEAD modes.\n"
        << "  --allow-ecb    Allow ECB for files larger than 16 KiB.\n"
        << "\n"
        << "Examples:\n"
        << "  aestool keygen --out artifacts/keys/aes256.key\n"
        << "  aestool keygen --out artifacts/keys/xts.key --xts\n"
        << "  aestool encrypt --mode gcm --text hello --key artifacts/keys/aes256.key --out ct.bin --aead\n"
        << "  aestool decrypt --mode gcm --in ct.bin --key artifacts/keys/aes256.key --out msg.txt --aead\n";
}

void validateAeadFlag(aes_tool::Mode mode, bool aeadFlag) {
    if (aes_tool::isAead(mode) && !aeadFlag) {
        throw std::invalid_argument("GCM/CCM require --aead to enable authenticated encryption");
    }
    if (!aes_tool::isAead(mode) && aeadFlag) {
        throw std::invalid_argument("--aead is only valid with gcm or ccm");
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        const Args args = parse(argc, argv);
        if (args.command.empty() || args.command == "help" || args.command == "--help") {
            usage();
            return args.command.empty() ? 1 : 0;
        }
        if (args.command == "--kat") return kat_runner::runKatFile(require(args, "kat"));

        if (args.command == "keygen") {
            const bool xts = get(args, "xts") == "1" || get(args, "xts") == "true";
            std::vector<uint8_t> key(xts ? 64 : 32);
            CryptoPP::AutoSeededRandomPool rng;
            rng.GenerateBlock(key.data(), key.size());
            if (!encoding::writeFile(require(args, "out"), key)) throw std::runtime_error("cannot write key");
            std::cout << "Keygen OK (" << key.size() << " bytes)\n";
            return 0;
        }

        const auto mode = aes_tool::parseMode(require(args, "mode"));
        validateAeadFlag(mode, args.aead);
        auto key = loadKey(args);
        misuse_guard::checkKeyLength(mode, key);
        std::string encodeMode = get(args, "encode", "raw");

        if (args.command == "encrypt") {
            const auto plaintext = loadInput(args);
            if (mode == aes_tool::Mode::ECB) misuse_guard::checkEcbAllowed(plaintext.size(), args.allowEcb);
            std::vector<uint8_t> iv = get(args, "iv").empty() && get(args, "nonce").empty()
                                          ? iv_manager::generateIv(mode)
                                          : encoding::fromHex(!get(args, "iv").empty() ? get(args, "iv") : get(args, "nonce"));
            iv_manager::validateIv(mode, iv);
            misuse_guard::checkAndRecordNonce(mode, key, iv);
            const auto aad = loadAad(args);
            const auto result = aes_tool::encrypt(mode, key, iv, plaintext, aad);
            const auto outFile = require(args, "out");
            if (!encoding::writeFile(outFile, encoding::encode(result.data, encodeMode))) throw std::runtime_error("cannot write output");
            sidecar::Metadata meta;
            meta.alg = "AES-256-" + aes_tool::modeName(mode);
            meta.mode = aes_tool::modeName(mode);
            meta.iv = iv;
            meta.aad = aad;
            meta.tag = result.tag;
            meta.encode = encodeMode;
            sidecar::save(sidecar::defaultPathForCiphertext(outFile), meta);
            std::cout << "Encrypt OK\n";
            return 0;
        }

        if (args.command == "decrypt") {
            const auto inFile = require(args, "in");
            sidecar::Metadata meta;
            bool haveMeta = false;
            try {
                meta = sidecar::load(sidecar::defaultPathForCiphertext(inFile));
                haveMeta = true;
                if (get(args, "encode").empty()) encodeMode = meta.encode;
            } catch (...) {
            }
            std::vector<uint8_t> iv = !get(args, "iv").empty() || !get(args, "nonce").empty()
                                          ? encoding::fromHex(!get(args, "iv").empty() ? get(args, "iv") : get(args, "nonce"))
                                          : haveMeta ? meta.iv
                                                     : std::vector<uint8_t>{};
            iv_manager::validateIv(mode, iv);
            const auto aad = loadAad(args, haveMeta ? &meta : nullptr);
            const auto tag = haveMeta ? meta.tag : std::vector<uint8_t>{};
            const auto cipher = encoding::decode(encoding::readFile(inFile), encodeMode);
            const auto plain = aes_tool::decrypt(mode, key, iv, cipher, aad, tag);
            if (!encoding::writeFile(require(args, "out"), plain)) throw std::runtime_error("cannot write output");
            std::cout << "Decrypt OK\n";
            return 0;
        }

        throw std::invalid_argument("Unknown command: " + args.command);
    } catch (const std::exception& ex) {
        std::cerr << "ERROR: " << ex.what() << "\n";
        return 1;
    }
}
