#include "bench.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace bench {

BenchResult measure(const std::function<void()>& fn, int warmup_secs, int runs, size_t bytes_per_run) {
    using clock = std::chrono::steady_clock;
    const auto warmup_end = clock::now() + std::chrono::seconds(warmup_secs);
    do {
        fn();
    } while (clock::now() < warmup_end);

    std::vector<double> samples;
    samples.reserve(static_cast<size_t>(runs));
    for (int i = 0; i < runs; ++i) {
        const auto t0 = clock::now();
        fn();
        const auto t1 = clock::now();
        samples.push_back(std::chrono::duration<double, std::milli>(t1 - t0).count());
    }

    std::sort(samples.begin(), samples.end());
    const double mean = std::accumulate(samples.begin(), samples.end(), 0.0) / samples.size();
    const double median = samples.size() % 2 ? samples[samples.size() / 2]
                                             : (samples[samples.size() / 2 - 1] + samples[samples.size() / 2]) / 2.0;
    double sq = 0.0;
    for (double x : samples) sq += (x - mean) * (x - mean);
    const double stddev = samples.size() > 1 ? std::sqrt(sq / (samples.size() - 1)) : 0.0;
    const double half_ci = 1.96 * stddev / std::sqrt(static_cast<double>(samples.size()));
    const double mbps = bytes_per_run ? (static_cast<double>(bytes_per_run) / (1024.0 * 1024.0)) / (mean / 1000.0) : 0.0;
    return {mean, median, stddev, mean - half_ci, mean + half_ci, mbps};
}

std::string csv_header() {
    return "operation,key_bits,file_size,mean_ms,median_ms,stddev_ms,ci95_lower,ci95_upper,throughput_mbps\n";
}

std::string csv_row(const std::string& operation, int bits, const std::string& file_size, const BenchResult& r) {
    std::ostringstream oss;
    oss << operation << "," << bits << "," << file_size << ","
        << r.mean_ms << "," << r.median_ms << "," << r.stddev_ms << ","
        << r.ci95_lower_ms << "," << r.ci95_upper_ms << ",";
    if (r.throughput_mbps > 0.0) oss << r.throughput_mbps;
    else oss << "N/A";
    oss << "\n";
    return oss.str();
}

size_t parse_size(const std::string& text) {
    size_t idx = 0;
    const size_t n = static_cast<size_t>(std::stoull(text, &idx));
    const std::string unit = text.substr(idx);
    if (unit.empty() || unit == "B") return n;
    if (unit == "KiB") return n * 1024ull;
    if (unit == "MiB") return n * 1024ull * 1024ull;
    if (unit == "GiB") return n * 1024ull * 1024ull * 1024ull;
    throw std::runtime_error("Invalid size suffix. Use B, KiB, MiB, or GiB");
}

} // namespace bench
