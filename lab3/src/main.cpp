#include "bench.h"
#include "encoding.h"
#include "hybrid.h"
#include "keymgmt.h"
#include "rsa_oaep.h"
#include "utils.h"

#include <iostream>
#include <map>
#include <stdexcept>

namespace {

struct Cli {
    std::string command;
    std::map<std::string, std::string> opt;
};

void usage() {
    std::cout
        << "rsatool <command> [options]\n"
        << "Commands:\n"
        << "  keygen  --bits 3072|4096 --pub pub.pem --priv priv.pem\n"
        << "  encrypt --in msg.bin --pub pub.pem --out ct.bin [--label LABEL] [--encode hex|base64|raw]\n"
        << "  decrypt --in ct.bin --priv priv.pem --out msg.bin [--label LABEL]\n"
        << "  bench   --op keygen|encrypt|decrypt|aes-gcm|ctr-hmac|hybrid [--bits 3072|4096] [--size 1MiB] [--runs 30]\n";
}

Cli parse(int argc, char** argv) {
    if (argc < 2) return {};
    Cli cli;
    cli.command = argv[1];
    for (int i = 2; i < argc; ++i) {
        std::string k = argv[i];
        if (k.rfind("--", 0) != 0) throw std::runtime_error("Unexpected argument: " + k);
        if (i + 1 >= argc || std::string(argv[i + 1]).rfind("--", 0) == 0) throw std::runtime_error("Missing value for " + k);
        cli.opt[k] = argv[++i];
    }
    return cli;
}

std::string get(const Cli& cli, const std::string& k, const std::string& def = "") {
    auto it = cli.opt.find(k);
    return it == cli.opt.end() ? def : it->second;
}

std::string need(const Cli& cli, const std::string& k) {
    const auto v = get(cli, k);
    if (v.empty()) throw std::runtime_error("Missing required option: " + k);
    return v;
}

void cmd_keygen(const Cli& cli) {
    const int bits = std::stoi(need(cli, "--bits"));
    auto pair = keymgmt::generate_key_pair(bits);
    keymgmt::save_keypair_all(pair.private_key.get(), bits, need(cli, "--pub"), need(cli, "--priv"));
    std::cout << "Keygen OK (" << bits << " bits)\n";
}

void cmd_encrypt(const Cli& cli) {
    const auto plaintext = utils::read_file(need(cli, "--in"));
    auto pub = keymgmt::load_public_key_pem(need(cli, "--pub"));
    const auto label = get(cli, "--label");
    const auto encode = get(cli, "--encode", "raw");
    const int bits = keymgmt::modulus_bits(pub.get());
    std::vector<uint8_t> ciphertext;
    if (rsa_oaep::check_plaintext_limit(plaintext.size(), static_cast<size_t>(bits))) {
        ciphertext = rsa_oaep::encrypt(plaintext, pub.get(), label);
        std::cout << "[INFO] Using direct RSA-OAEP mode.\n";
    } else {
        std::cout << "[INFO] File size exceeds RSA-OAEP limit. Switching to Hybrid mode.\n";
        ciphertext = hybrid::encrypt_to_bytes(plaintext, pub.get(), label);
    }
    if (encode == "raw") utils::write_file(need(cli, "--out"), ciphertext);
    else if (encode == "hex") utils::write_text(need(cli, "--out"), encoding::hex_encode(ciphertext));
    else if (encode == "base64") utils::write_text(need(cli, "--out"), encoding::base64_encode(ciphertext));
    else throw std::runtime_error("Unsupported encode: " + encode);
    std::cout << "Encrypt OK\n";
}

void cmd_decrypt(const Cli& cli) {
    auto data = utils::read_file(need(cli, "--in"));
    auto priv = keymgmt::load_private_key_pem(need(cli, "--priv"));
    const auto label = get(cli, "--label");
    std::vector<uint8_t> plaintext;
    if (hybrid::looks_like_envelope(data)) plaintext = hybrid::decrypt_from_bytes(data, priv.get(), label);
    else plaintext = rsa_oaep::decrypt(data, priv.get(), label);
    utils::write_file(need(cli, "--out"), plaintext);
    std::cout << "Decrypt OK\n";
}

void cmd_bench(const Cli& cli) {
    const std::string op = need(cli, "--op");
    const int bits = std::stoi(get(cli, "--bits", "3072"));
    const int runs = std::stoi(get(cli, "--runs", "30"));
    const std::string size_text = get(cli, "--size", "1KiB");
    const size_t size = bench::parse_size(size_text);
    std::cout << bench::csv_header();

    if (op == "keygen") {
        const auto r = bench::measure([&] { auto k = keymgmt::generate_key_pair(bits); (void)k; }, 1, runs);
        std::cout << bench::csv_row("keygen", bits, "N/A", r);
    } else if (op == "encrypt" || op == "decrypt") {
        auto pair = keymgmt::generate_key_pair(bits);
        std::vector<uint8_t> msg(32, 0x41);
        auto ct = rsa_oaep::encrypt(msg, pair.public_key.get());
        if (op == "encrypt") {
            const auto r = bench::measure([&] { auto x = rsa_oaep::encrypt(msg, pair.public_key.get()); (void)x; }, 1, runs);
            std::cout << bench::csv_row("encrypt", bits, "small", r);
        } else {
            const auto r = bench::measure([&] { auto x = rsa_oaep::decrypt(ct, pair.private_key.get()); (void)x; }, 1, runs);
            std::cout << bench::csv_row("decrypt", bits, "small", r);
        }
    } else if (op == "aes-gcm") {
        std::vector<uint8_t> msg(size, 0x42);
        const auto r = bench::measure([&] { auto x = hybrid::aes_gcm_encrypt_for_bench(msg); (void)x; }, 1, runs, size);
        std::cout << bench::csv_row(op, 0, size_text, r);
    } else if (op == "ctr-hmac") {
        std::vector<uint8_t> msg(size, 0x42);
        const auto r = bench::measure([&] { auto x = hybrid::aes_ctr_hmac_encrypt_for_bench(msg); (void)x; }, 1, runs, size);
        std::cout << bench::csv_row(op, 0, size_text, r);
    } else if (op == "hybrid") {
        auto pair = keymgmt::generate_key_pair(bits);
        std::vector<uint8_t> msg(size, 0x42);
        const auto r = bench::measure([&] { auto x = hybrid::encrypt_to_bytes(msg, pair.public_key.get()); (void)x; }, 1, runs, size);
        std::cout << bench::csv_row(op, bits, size_text, r);
    } else {
        throw std::runtime_error("Unknown bench op: " + op);
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        const auto cli = parse(argc, argv);
        if (cli.command.empty()) {
            usage();
            return 1;
        }
        if (cli.command == "keygen") cmd_keygen(cli);
        else if (cli.command == "encrypt") cmd_encrypt(cli);
        else if (cli.command == "decrypt") cmd_decrypt(cli);
        else if (cli.command == "bench") cmd_bench(cli);
        else {
            usage();
            return 1;
        }
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "ERROR: " << ex.what() << "\n";
        return 2;
    }
}
