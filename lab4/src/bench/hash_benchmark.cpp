#include "hashtool/hash_benchmark.h"

#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>

namespace {

std::uintmax_t file_size_bytes(const std::string& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        throw std::runtime_error("Cannot open benchmark input: " + path);
    }
    return static_cast<std::uintmax_t>(file.tellg());
}

std::string algo_name(HashAlgo algo) {
    switch (algo) {
        case HashAlgo::SHA224: return "sha224";
        case HashAlgo::SHA256: return "sha256";
        case HashAlgo::SHA384: return "sha384";
        case HashAlgo::SHA512: return "sha512";
        case HashAlgo::SHA3_224: return "sha3-224";
        case HashAlgo::SHA3_256: return "sha3-256";
        case HashAlgo::SHA3_384: return "sha3-384";
        case HashAlgo::SHA3_512: return "sha3-512";
        case HashAlgo::SHAKE128: return "shake128";
        case HashAlgo::SHAKE256: return "shake256";
    }
    return "unknown";
}

} // namespace

bool run_hash_benchmark(const BenchmarkOptions& opts) {
    try {
        if (opts.input_path.empty()) {
            throw std::invalid_argument("benchmark requires --in FILE");
        }
        if (opts.rounds == 0) {
            throw std::invalid_argument("benchmark --rounds must be greater than 0");
        }

        HashOptions hash_opts{opts.algo, opts.outlen, true};
        const auto size_bytes = file_size_bytes(opts.input_path);
        const double size_mib = static_cast<double>(size_bytes) / (1024.0 * 1024.0);

        for (std::size_t i = 0; i < opts.warmup_rounds; ++i) {
            (void)hash_file(opts.input_path, hash_opts);
        }

        std::cout << "algo,file,bytes,mib,run,seconds,throughput_mib_s\n";
        for (std::size_t run = 1; run <= opts.rounds; ++run) {
            const auto start = std::chrono::steady_clock::now();
            (void)hash_file(opts.input_path, hash_opts);
            const auto end = std::chrono::steady_clock::now();

            const std::chrono::duration<double> elapsed = end - start;
            const double seconds = elapsed.count();
            const double throughput = seconds > 0.0 ? size_mib / seconds : 0.0;

            std::cout << algo_name(opts.algo) << ','
                      << opts.input_path << ','
                      << size_bytes << ','
                      << std::fixed << std::setprecision(3) << size_mib << ','
                      << run << ','
                      << std::setprecision(6) << seconds << ','
                      << std::setprecision(3) << throughput << "\n";
        }

        return true;
    } catch (const std::exception& e) {
        std::cerr << "Benchmark error: " << e.what() << "\n";
        return false;
    }
}

