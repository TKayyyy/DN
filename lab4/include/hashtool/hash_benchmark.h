#pragma once

#include "hashtool/hashing_suite.h"

#include <cstddef>
#include <string>

struct BenchmarkOptions {
    HashAlgo algo;
    std::string input_path;
    std::size_t rounds = 30;
    std::size_t warmup_rounds = 2;
    std::size_t outlen = 32;
};

bool run_hash_benchmark(const BenchmarkOptions& opts);

