#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <stdexcept>
#include <cstdlib>
#include <limits>
#include "hashtool/hash_benchmark.h"
#include "hashtool/hashing_suite.h"
#include "hashtool/hashing_kat_runner.h"
#include "hashtool/x509_certificate_tool.h"

namespace {

void print_usage() {
    std::cerr 
        << "Usage:\n"
        << "  hashtool --algo ALGO --in FILE [--out FILE] [--outlen N] [--stream]\n"
        << "  hashtool --algo ALGO --text STRING\n"
        << "  hashtool --kat vectors.jsonl\n"
        << "  hashtool cert --in cert.pem [--issuer issuer.pem] [--verify]\n"
        << "  hashtool bench --algo ALGO --in FILE [--rounds N] [--warmup N] [--outlen N]\n\n"
        << "Algorithms: sha224 sha256 sha384 sha512\n"
        << "            sha3-224 sha3-256 sha3-384 sha3-512\n"
        << "            shake128 shake256\n";
}

std::string next_arg(int argc, char* argv[], int& i, const std::string& arg) {
    if (i + 1 >= argc) {
        throw std::invalid_argument(arg + " requires a value");
    }
    return argv[++i];
}

std::size_t parse_size(const std::string& value, const std::string& name) {
    std::size_t pos = 0;
    unsigned long long parsed = 0;
    try {
        parsed = std::stoull(value, &pos, 10);
    } catch (...) {
        throw std::invalid_argument(name + " must be a positive integer");
    }
    if (pos != value.size() || parsed == 0 || parsed > std::numeric_limits<std::size_t>::max()) {
        throw std::invalid_argument(name + " must be a positive integer");
    }
    return static_cast<std::size_t>(parsed);
}

bool run_hash_mode(int argc, char* argv[], int start_index) {
    std::string algo_str, infile, outfile, text_input, kat_file;
    size_t outlen = 32;
    bool stream_mode = false;

    for (int i = start_index; i < argc; ++i) {
        std::string arg = argv[i];
        if      (arg == "--algo")   algo_str   = next_arg(argc, argv, i, arg);
        else if (arg == "--in")     infile     = next_arg(argc, argv, i, arg);
        else if (arg == "--out")    outfile    = next_arg(argc, argv, i, arg);
        else if (arg == "--text")   text_input = next_arg(argc, argv, i, arg);
        else if (arg == "--outlen") outlen     = parse_size(next_arg(argc, argv, i, arg), "--outlen");
        else if (arg == "--stream") stream_mode = true;
        else if (arg == "--kat")    kat_file   = next_arg(argc, argv, i, arg);
        else {
            throw std::invalid_argument("unknown argument: " + arg);
        }
    }

    if (!kat_file.empty()) {
        return run_kat(kat_file);
    }

    if (algo_str.empty()) {
        throw std::invalid_argument("--algo is required");
    }
    if (!text_input.empty() && !infile.empty()) {
        throw std::invalid_argument("use only one input source: --text or --in");
    }
    if (text_input.empty() && infile.empty()) {
        throw std::invalid_argument("provide --in FILE or --text STRING");
    }

    HashOptions opts;
    opts.algo = parse_algo(algo_str);
    opts.outlen = outlen;
    opts.stream_mode = stream_mode;

    std::vector<uint8_t> digest;
    if (!text_input.empty()) {
        std::vector<uint8_t> data(text_input.begin(), text_input.end());
        digest = hash_buffer(data, opts);
    } else {
        digest = hash_file(infile, opts);
    }

    if (!outfile.empty()) {
        std::ofstream out(outfile, std::ios::binary);
        if (!out) {
            throw std::runtime_error("cannot write: " + outfile);
        }
        out.write(reinterpret_cast<const char*>(digest.data()), digest.size());
    } else {
        std::cout << to_hex(digest) << "\n";
    }

    return true;
}

bool run_cert_mode(int argc, char* argv[]) {
    CertificateOptions opts;

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--in") {
            opts.cert_path = next_arg(argc, argv, i, arg);
        } else if (arg == "--issuer") {
            opts.issuer_path = next_arg(argc, argv, i, arg);
        } else if (arg == "--verify") {
            opts.verify_signature = true;
        } else {
            throw std::invalid_argument("unknown cert argument: " + arg);
        }
    }

    if (opts.cert_path.empty()) {
        throw std::invalid_argument("cert mode requires --in cert.pem");
    }

    return inspect_certificate(opts);
}

bool run_bench_mode(int argc, char* argv[]) {
    std::string algo_str;
    BenchmarkOptions opts;

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--algo") {
            algo_str = next_arg(argc, argv, i, arg);
        } else if (arg == "--in") {
            opts.input_path = next_arg(argc, argv, i, arg);
        } else if (arg == "--rounds") {
            opts.rounds = parse_size(next_arg(argc, argv, i, arg), "--rounds");
        } else if (arg == "--warmup") {
            opts.warmup_rounds = parse_size(next_arg(argc, argv, i, arg), "--warmup");
        } else if (arg == "--outlen") {
            opts.outlen = parse_size(next_arg(argc, argv, i, arg), "--outlen");
        } else {
            throw std::invalid_argument("unknown bench argument: " + arg);
        }
    }

    if (algo_str.empty()) {
        throw std::invalid_argument("bench mode requires --algo ALGO");
    }
    opts.algo = parse_algo(algo_str);
    return run_hash_benchmark(opts);
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    try {
        const std::string mode = argv[1];
        bool ok = false;
        if (mode == "cert") {
            ok = run_cert_mode(argc, argv);
        } else if (mode == "bench") {
            ok = run_bench_mode(argc, argv);
        } else if (mode == "hash") {
            ok = run_hash_mode(argc, argv, 2);
        } else {
            ok = run_hash_mode(argc, argv, 1);
        }
        return ok ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        print_usage();
        return 1;
    }
}
