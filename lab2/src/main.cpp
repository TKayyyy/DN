#include "aes_ctr.h"
#include "cli_parser.h"
#include "encoding.h"
#include "file_io.h"
#include "kat_runner.h"
#include "xts_demo.h"

#include <algorithm>
#include <array>
#include <iostream>
#include <random>
#include <stdexcept>
#include <vector>

namespace {

std::vector<uint8_t> load_key(const cli_parser::CliArgs& args) {
    if (!args.key_hex.empty()) {
        auto key = encoding::from_hex(args.key_hex);
        if (key.size() != 16 && key.size() != 24 && key.size() != 32 && key.size() != 48 && key.size() != 64) {
            throw std::runtime_error("key hex must encode 16, 24, 32, 48, or 64 bytes");
        }
        return key;
    }
    if (!args.key_file.empty()) {
        auto key = file_io::read_all(args.key_file);
        if (key.size() != 16 && key.size() != 24 && key.size() != 32 && key.size() != 48 && key.size() != 64) {
            throw std::runtime_error("key file must contain 16, 24, 32, 48, or 64 bytes");
        }
        return key;
    }
    throw std::runtime_error("missing key");
}

aes128::Block load_iv(const cli_parser::CliArgs& args) {
    if (!args.iv_hex.empty()) return file_io::load_exact16_hex(args.iv_hex, "iv");
    if (!args.iv_file.empty()) return file_io::load_exact16(args.iv_file, "iv");
    throw std::runtime_error("missing iv");
}

void write_random_key_iv(const cli_parser::CliArgs& args) {
    int bits = 128;
    if (!args.key_bits.empty()) bits = std::stoi(args.key_bits);
    if (bits != 128 && bits != 192 && bits != 256 && bits != 512) {
        throw std::runtime_error("--key-bits must be 128, 192, 256, or 512");
    }
    std::random_device rd;
    std::vector<uint8_t> key(static_cast<size_t>(bits / 8));
    std::vector<uint8_t> iv(16);
    for (auto& b : key) b = static_cast<uint8_t>(rd());
    for (auto& b : iv) b = static_cast<uint8_t>(rd());
    file_io::write_all(args.key_out, key);
    file_io::write_all(args.iv_out, iv);
}

} // namespace

int main(int argc, char** argv) {
    try {
        auto args = cli_parser::parse_args(argc, argv);
        if (args.command.empty() || args.command == "help" || args.command == "--help") {
            cli_parser::print_usage();
            return args.command.empty() ? 1 : 0;
        }
        if (!args.kat_file.empty()) return kat_runner::run(args.kat_file);

        if (args.command == "keygen") {
            if (args.key_out.empty() || args.iv_out.empty()) throw std::runtime_error("keygen requires --key-out and --iv-out");
            write_random_key_iv(args);
            std::cout << "Keygen OK\n";
            return 0;
        }

        if (args.command == "encrypt" || args.command == "decrypt") {
            if (args.mode != "ctr" && args.mode != "xts-demo") throw std::runtime_error("Lab 2 supports --mode ctr or xts-demo");
            if (args.in_file.empty() || args.out_file.empty()) throw std::runtime_error("missing --in or --out");
            const auto key = load_key(args);
            const auto iv = load_iv(args);
            if (args.mode == "ctr") {
                if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
                    throw std::runtime_error("CTR key must be 16, 24, or 32 bytes");
                }
                aes_ctr::AesCtr ctr(key, iv, args.verbose);
                aes_ctr::process_file(args.in_file, args.out_file, ctr);
            } else {
                if (args.command != "encrypt") {
                    throw std::runtime_error("xts-demo is an encryption-side demonstration only");
                }
                xts_demo::process_file(args.in_file, args.out_file, key, iv, args.verbose);
            }
            std::cout << (args.command == "encrypt" ? "Encrypt OK\n" : "Decrypt OK\n");
            return 0;
        }

        throw std::runtime_error("unknown command: " + args.command);
    } catch (const std::exception& ex) {
        std::cerr << "ERROR: " << ex.what() << "\n";
        return 1;
    }
}
