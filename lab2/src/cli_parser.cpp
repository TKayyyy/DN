#include "cli_parser.h"

#include <iostream>
#include <stdexcept>
#include <string>

namespace cli_parser {

CliArgs parse_args(int argc, char** argv) {
    CliArgs args;
    if (argc < 2) return args;
    args.command = argv[1];
    if (args.command == "--kat") {
        if (argc < 3) throw std::invalid_argument("--kat requires a file");
        args.kat_file = argv[2];
        return args;
    }
    for (int i = 2; i < argc; ++i) {
        std::string opt = argv[i];
        if (opt == "--verbose") {
            args.verbose = true;
            continue;
        }
        if (i + 1 >= argc) throw std::invalid_argument("missing value for " + opt);
        std::string val = argv[++i];
        if (opt == "--mode") args.mode = val;
        else if (opt == "--key") args.key_file = val;
        else if (opt == "--key-hex") args.key_hex = val;
        else if (opt == "--iv") args.iv_file = val;
        else if (opt == "--iv-hex") args.iv_hex = val;
        else if (opt == "--in") args.in_file = val;
        else if (opt == "--out") args.out_file = val;
        else if (opt == "--key-out") args.key_out = val;
        else if (opt == "--iv-out") args.iv_out = val;
        else if (opt == "--kat") args.kat_file = val;
        else if (opt == "--key-bits") args.key_bits = val;
        else if (opt == "--sector-hex") args.sector_hex = val;
        else throw std::invalid_argument("unknown option: " + opt);
    }
    return args;
}

void print_usage() {
    std::cout
        << "Usage:\n"
        << "  aestool keygen --key-out key.bin --iv-out iv.bin [--key-bits 128|192|256|512]\n"
        << "  aestool encrypt --mode ctr --key key.bin|--key-hex HEX --iv iv.bin|--iv-hex HEX --in msg.bin --out ct.bin [--verbose]\n"
        << "  aestool decrypt --mode ctr --key key.bin|--key-hex HEX --iv iv.bin|--iv-hex HEX --in ct.bin --out msg.bin\n"
        << "  aestool encrypt --mode xts-demo --key key.bin|--key-hex HEX --iv tweak.bin|--iv-hex HEX --in disk.bin --out disk.ct\n"
        << "  aestool --kat tests/vectors/fips197_aes128.json\n";
}

} // namespace cli_parser
