#include "cli.h"

#include "mldsa.h"
#include "mlkem.h"
#include "pqcert.h"
#include "utils.h"

#include <fstream>
#include <cctype>
#include <iostream>
#include <map>
#include <stdexcept>
#include <set>

namespace cli {
namespace {

struct Args {
    std::string command;
    std::map<std::string, std::string> opts;
    std::vector<std::string> positional;
};

std::string optionName(const std::string& token) {
    static const std::set<std::string> names = {
        "algo", "pub", "priv", "format", "in", "out", "sig", "encode",
        "ct", "ss", "ss1", "ss2", "list", "count", "ca-priv",
        "subject", "subject-pub", "issuer", "cert", "ca-pub"
    };

    std::string stripped = token;
    while (!stripped.empty() && stripped.front() == '-') stripped.erase(stripped.begin());
    if (names.count(stripped) != 0) return stripped;

    for (const auto& name : names) {
        if (token == "--" + name || token == "-" + name || token == name) return name;
        if (token.size() > name.size() && token.rfind(name) == token.size() - name.size()) {
            const auto prefix = token.substr(0, token.size() - name.size());
            bool optionPrefix = !prefix.empty();
            for (unsigned char c : prefix) {
                if (std::isalnum(c) || c == '_' || c == '\\' || c == '/' || c == '.') {
                    optionPrefix = false;
                    break;
                }
            }
            if (optionPrefix) return name;
        }
    }
    return "";
}

Args parse(const std::vector<std::string>& argv) {
    Args args;
    if (argv.empty()) return args;
    args.command = argv[0];
    for (size_t i = 1; i < argv.size(); ++i) {
        const auto key = optionName(argv[i]);
        if (key.empty()) {
            args.positional.push_back(argv[i]);
            continue;
        }
        if (i + 1 >= argv.size() || !optionName(argv[i + 1]).empty()) {
            throw std::invalid_argument("Missing value for " + argv[i]);
        }
        args.opts[key] = argv[++i];
    }
    return args;
}

std::string get(const Args& args, const std::string& key, const std::string& fallback = "") {
    const auto it = args.opts.find(key);
    if (it != args.opts.end()) return it->second;
    const auto dashed = args.opts.find("--" + key);
    return dashed == args.opts.end() ? fallback : dashed->second;
}

std::string require(const Args& args, const std::string& key) {
    const auto value = get(args, key);
    if (value.empty()) throw std::invalid_argument("Missing required option --" + key);
    return value;
}

std::string getPathArg(const Args& args, const std::string& key, size_t positionalIndex) {
    const auto value = get(args, key);
    if (!value.empty()) return value;
    if (positionalIndex < args.positional.size()) return args.positional[positionalIndex];
    throw std::invalid_argument("Missing required option --" + key);
}

bool isMldsa(const std::string& algo) {
    return algo == "mldsa-44" || algo == "ml-dsa-44" ||
           algo == "mldsa-65" || algo == "ml-dsa-65" ||
           algo == "mldsa-87" || algo == "ml-dsa-87";
}

bool isMlkem(const std::string& algo) {
    return algo == "mlkem-512" || algo == "ml-kem-512" ||
           algo == "mlkem-768" || algo == "ml-kem-768" ||
           algo == "mlkem-1024" || algo == "ml-kem-1024";
}

std::string inferAlgo(const Args& args) {
    auto algo = get(args, "algo");
    if (!algo.empty()) return algo;
    if (!args.positional.empty() && (isMldsa(args.positional[0]) || isMlkem(args.positional[0]))) {
        return args.positional[0];
    }
    for (const auto& kv : args.opts) {
        if (isMldsa(kv.second) || isMlkem(kv.second)) return kv.second;
    }
    throw std::invalid_argument("Missing required option --algo");
}

std::vector<std::pair<std::string, std::string>> readPairs(const std::string& listFile) {
    std::ifstream in(listFile);
    if (!in) throw std::runtime_error("Cannot open list file: " + listFile);
    std::vector<std::pair<std::string, std::string>> pairs;
    std::string a;
    std::string b;
    while (in >> a >> b) pairs.push_back({a, b});
    return pairs;
}

} // namespace

void printUsage() {
    std::cout
        << "Usage:\n"
        << "  pqtool keygen --algo mldsa-44|mldsa-65|mlkem-512 --pub pub.pem --priv priv.pem [--format pem|raw]\n"
        << "  pqtool sign --algo mldsa-44 --priv priv.pem --in msg.bin --out sig.bin [--encode raw|base64]\n"
        << "  pqtool verify --algo mldsa-44 --pub pub.pem --in msg.bin --sig sig.bin [--encode raw|base64]\n"
        << "  pqtool encaps --algo mlkem-512 --pub pub.pem --ct ct.bin --ss ss.bin\n"
        << "  pqtool decaps --algo mlkem-512 --priv priv.pem --ct ct.bin --ss ss.bin\n"
        << "  pqtool compare-ss --ss1 alice_ss.bin --ss2 bob_ss.bin\n"
        << "  pqtool batch-verify --algo mldsa-44 --pub pub.pem --list pairs.txt\n"
        << "  pqtool batch-decaps --algo mlkem-512 --priv priv.pem --ct ct.bin --count 100\n"
        << "  pqtool cert-issue --algo mldsa-44 --ca-priv ca_priv.pem --subject Alice --subject-pub alice_pub.pem --issuer PQ-CA --out cert.json\n"
        << "  pqtool cert-verify --algo mldsa-44 --cert cert.json --ca-pub ca_pub.pem\n";
}

int run(const std::vector<std::string>& argv) {
    try {
        const auto args = parse(argv);
        if (args.command.empty() || args.command == "--help" || args.command == "help") {
            printUsage();
            return args.command.empty() ? 1 : 0;
        }

        if (args.command == "compare-ss") {
            const bool same = mlkem::compareSharedSecrets(require(args, "ss1"), require(args, "ss2"));
            std::cout << (same ? "MATCH" : "MISMATCH") << '\n';
            return same ? 0 : 2;
        }

        const auto algo = inferAlgo(args);
        const auto encode = get(args, "encode", "raw");

        if (args.command == "keygen") {
            const auto pub = getPathArg(args, "pub", 1);
            const auto priv = getPathArg(args, "priv", 2);
            const auto format = get(args, "format", "pem");
            bool ok = false;
            if (isMldsa(algo)) ok = mldsa::keygen(pub, priv, mldsa::parseParamSet(algo), format);
            else if (isMlkem(algo)) ok = mlkem::keygen(pub, priv, mlkem::parseParamSet(algo), format);
            else throw std::invalid_argument("Unsupported algorithm: " + algo);
            if (!ok) throw std::runtime_error("keygen failed");
            utils::printSuccess("Key generation OK");
            return 0;
        }

        if (args.command == "sign") {
            if (!isMldsa(algo)) throw std::invalid_argument("sign requires ML-DSA");
            if (!mldsa::sign(getPathArg(args, "priv", 1), getPathArg(args, "in", 2), getPathArg(args, "out", 3),
                             mldsa::parseParamSet(algo), encode)) {
                throw std::runtime_error("sign failed");
            }
            utils::printSuccess("Sign OK");
            return 0;
        }

        if (args.command == "verify") {
            if (!isMldsa(algo)) throw std::invalid_argument("verify requires ML-DSA");
            const bool valid = mldsa::verify(getPathArg(args, "pub", 1), getPathArg(args, "in", 2), getPathArg(args, "sig", 3),
                                            mldsa::parseParamSet(algo), encode);
            std::cout << (valid ? "VALID" : "INVALID") << '\n';
            return valid ? 0 : 2;
        }

        if (args.command == "encaps") {
            if (!isMlkem(algo)) throw std::invalid_argument("encaps requires ML-KEM");
            if (!mlkem::encaps(getPathArg(args, "pub", 1), getPathArg(args, "ct", 2), getPathArg(args, "ss", 3),
                               mlkem::parseParamSet(algo))) {
                throw std::runtime_error("encaps failed");
            }
            utils::printSuccess("Encaps OK");
            return 0;
        }

        if (args.command == "decaps") {
            if (!isMlkem(algo)) throw std::invalid_argument("decaps requires ML-KEM");
            if (!mlkem::decaps(getPathArg(args, "priv", 1), getPathArg(args, "ct", 2), getPathArg(args, "ss", 3),
                               mlkem::parseParamSet(algo))) {
                throw std::runtime_error("decaps failed");
            }
            utils::printSuccess("Decaps OK");
            return 0;
        }

        if (args.command == "batch-verify") {
            if (!isMldsa(algo)) throw std::invalid_argument("batch-verify requires ML-DSA");
            const auto pairs = readPairs(require(args, "list"));
            const int ok = mldsa::batchVerify(require(args, "pub"), pairs, mldsa::parseParamSet(algo), encode);
            std::cout << "Batch summary: " << ok << "/" << pairs.size() << " valid\n";
            return ok == static_cast<int>(pairs.size()) ? 0 : 2;
        }

        if (args.command == "batch-decaps") {
            if (!isMlkem(algo)) throw std::invalid_argument("batch-decaps requires ML-KEM");
            const int count = std::stoi(require(args, "count"));
            const int ok = mlkem::batchDecaps(require(args, "priv"), require(args, "ct"), count,
                                              mlkem::parseParamSet(algo));
            std::cout << "Batch decaps summary: " << ok << "/" << count << " completed\n";
            return ok == count ? 0 : 2;
        }

        if (args.command == "cert-issue") {
            if (!isMldsa(algo)) throw std::invalid_argument("cert-issue requires ML-DSA");
            const auto param = mldsa::parseParamSet(algo);
            const auto caPriv = mldsa::loadPrivKey(require(args, "ca-priv"), param);
            const auto subjectPub = mldsa::loadPubKey(require(args, "subject-pub"), param);
            const auto cert = pqcert::issueCertificate(require(args, "subject"), subjectPub,
                                                       require(args, "issuer"), caPriv, param);
            if (!pqcert::saveCertificate(cert, require(args, "out"))) {
                throw std::runtime_error("cannot save certificate");
            }
            utils::printSuccess("Certificate issue OK");
            return 0;
        }

        if (args.command == "cert-verify") {
            if (!isMldsa(algo)) throw std::invalid_argument("cert-verify requires ML-DSA");
            const auto param = mldsa::parseParamSet(algo);
            const auto cert = pqcert::loadCertificate(require(args, "cert"));
            const auto caPub = mldsa::loadPubKey(require(args, "ca-pub"), param);
            const bool valid = pqcert::verifyCertificate(cert, caPub, param);
            std::cout << (valid ? "CERT VALID" : "CERT INVALID") << '\n';
            return valid ? 0 : 2;
        }

        throw std::invalid_argument("Unknown command: " + args.command);
    } catch (const std::exception& ex) {
        utils::printError(ex.what());
        return 1;
    }
}

} // namespace cli
