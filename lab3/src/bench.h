#pragma once

#include <functional>
#include <string>

namespace bench {

struct BenchResult {
    double mean_ms{};
    double median_ms{};
    double stddev_ms{};
    double ci95_lower_ms{};
    double ci95_upper_ms{};
    double throughput_mbps{};
};

BenchResult measure(const std::function<void()>& fn, int warmup_secs, int runs, size_t bytes_per_run = 0);
std::string csv_header();
std::string csv_row(const std::string& operation, int bits, const std::string& file_size, const BenchResult& r);
size_t parse_size(const std::string& text);

} // namespace bench
