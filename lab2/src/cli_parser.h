#pragma once

#include <string>

namespace cli_parser {

struct CliArgs {
    std::string command;
    std::string mode;
    std::string key_file;
    std::string key_hex;
    std::string iv_file;
    std::string iv_hex;
    std::string in_file;
    std::string out_file;
    std::string key_out;
    std::string iv_out;
    std::string kat_file;
    std::string key_bits;
    std::string sector_hex;
    bool verbose = false;
};

CliArgs parse_args(int argc, char** argv);
void print_usage();

} // namespace cli_parser
