#include "cli.h"

#include "ecdsa.h"
#include "rsa_pss.h"
#include "utils.h"

#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>

namespace cli {
namespace {

struct ParsedArgs {
    std::string command;
    std::map<std::string, std::string> opts;
};

ParsedArgs parse(const std::vector<std::string>& args) {
    if (args.empty()) {
        return {};
    }
    ParsedArgs parsed;
    parsed.command = args[0];
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string& key = args[i];
        if (key.rfind("--", 0) != 0) {
            throw std::invalid_argument("Unexpected argument: " + key);
        }
        if (i + 1 >= args.size() || args[i + 1].rfind("--", 0) == 0) {
            throw std::invalid_argument("Missing value for option: " + key);
        }
        parsed.opts[key.substr(2)] = args[++i];
    }
    return parsed;
}

std::string get(const ParsedArgs& args, const std::string& name,
                const std::string& fallback = "") {
    auto it = args.opts.find(name);
    return it == args.opts.end() ? fallback : it->second;
}

std::string require(const ParsedArgs& args, const std::string& name) {
    auto value = get(args, name);
    if (value.empty()) {
        throw std::invalid_argument("Missing required option --" + name);
    }
    return value;
}

bool isEcdsa(const std::string& algo) {
    return algo == "ecdsa-p256" || algo == "ecdsa-p384";
}

ecdsa::Curve curveFromAlgo(const std::string& algo) {
    if (algo == "ecdsa-p256") return ecdsa::Curve::P256;
    if (algo == "ecdsa-p384") return ecdsa::Curve::P384;
    throw std::invalid_argument("Unsupported ECDSA algorithm: " + algo);
}

std::vector<std::pair<std::string, std::string>> readPairs(const std::string& listFile) {
    std::ifstream in(listFile);
    if (!in) {
        throw std::runtime_error("Cannot open list file: " + listFile);
    }
    std::vector<std::pair<std::string, std::string>> pairs;
    std::string msg;
    std::string sig;
    while (in >> msg >> sig) {
        pairs.push_back({msg, sig});
    }
    return pairs;
}

} // namespace

void printUsage() {
    std::cout
        << "Usage:\n"
        << "  sigtool keygen --algo ecdsa-p256|ecdsa-p384|rsa-pss-3072 --pub pub.pem --priv priv.pem [--format pem|der]\n"
        << "  sigtool sign --algo ecdsa-p256|ecdsa-p384|rsa-pss-3072 --priv priv.pem --in msg.bin --out sig.bin [--hash sha256|sha384] [--encode raw|der|base64|hex]\n"
        << "  sigtool verify --algo ecdsa-p256|ecdsa-p384|rsa-pss-3072 --pub pub.pem --in msg.bin --sig sig.bin [--hash sha256|sha384] [--encode raw|der|base64|hex]\n"
        << "  sigtool batch-verify --algo ecdsa-p256|ecdsa-p384|rsa-pss-3072 --pub pub.pem --list pairs.txt [--hash sha256|sha384] [--encode raw|der|base64|hex]\n\n"
        << "Exit codes: 0 = success/valid, 1 = usage or runtime error, 2 = invalid signature.\n";
}

int run(const std::vector<std::string>& args) {
    try {
        const ParsedArgs parsed = parse(args);
        if (parsed.command.empty() || parsed.command == "help" || parsed.command == "--help") {
            printUsage();
            return parsed.command.empty() ? 1 : 0;
        }

        const std::string algo = require(parsed, "algo");
        const std::string hash = get(parsed, "hash", algo == "ecdsa-p384" ? "sha384" : "sha256");
        const std::string encode = get(parsed, "encode", "raw");

        if (parsed.command == "keygen") {
            const std::string pub = require(parsed, "pub");
            const std::string priv = require(parsed, "priv");
            const std::string format = get(parsed, "format", "pem");
            bool ok = false;
            if (isEcdsa(algo)) {
                ok = ecdsa::keygen(pub, priv, curveFromAlgo(algo), format);
            } else if (algo == "rsa-pss-3072") {
                ok = rsapss::keygen(pub, priv, 3072, format);
            } else {
                throw std::invalid_argument("Unsupported algorithm: " + algo);
            }
            if (!ok) throw std::runtime_error("Key generation failed");
            utils::printSuccess("Key generation OK");
            return 0;
        }

        if (parsed.command == "sign") {
            const std::string priv = require(parsed, "priv");
            const std::string in = require(parsed, "in");
            const std::string out = require(parsed, "out");
            bool ok = false;
            if (isEcdsa(algo)) {
                ok = ecdsa::sign(priv, in, out, curveFromAlgo(algo), hash, encode);
            } else if (algo == "rsa-pss-3072") {
                ok = rsapss::sign(priv, in, out, hash, encode);
            } else {
                throw std::invalid_argument("Unsupported algorithm: " + algo);
            }
            if (!ok) throw std::runtime_error("Signing failed");
            utils::printSuccess("Sign OK");
            return 0;
        }

        if (parsed.command == "verify") {
            const std::string pub = require(parsed, "pub");
            const std::string in = require(parsed, "in");
            const std::string sig = require(parsed, "sig");
            bool valid = false;
            if (isEcdsa(algo)) {
                valid = ecdsa::verify(pub, in, sig, curveFromAlgo(algo), hash, encode);
            } else if (algo == "rsa-pss-3072") {
                valid = rsapss::verify(pub, in, sig, hash, encode);
            } else {
                throw std::invalid_argument("Unsupported algorithm: " + algo);
            }
            std::cout << (valid ? "VALID" : "INVALID") << '\n';
            return valid ? 0 : 2;
        }

        if (parsed.command == "batch-verify") {
            const std::string pub = require(parsed, "pub");
            const auto pairs = readPairs(require(parsed, "list"));
            int ok = 0;
            if (isEcdsa(algo)) {
                ok = ecdsa::batchVerify(pub, pairs, curveFromAlgo(algo), hash, encode);
            } else if (algo == "rsa-pss-3072") {
                ok = rsapss::batchVerify(pub, pairs, hash, encode);
            } else {
                throw std::invalid_argument("Unsupported algorithm: " + algo);
            }
            std::cout << "Batch summary: " << ok << "/" << pairs.size() << " valid\n";
            return ok == static_cast<int>(pairs.size()) ? 0 : 2;
        }

        throw std::invalid_argument("Unknown command: " + parsed.command);
    } catch (const std::exception& ex) {
        utils::printError(ex.what());
        return 1;
    }
}

} // namespace cli
