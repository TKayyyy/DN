#include "mldsa.h"
#include "mlkem.h"
#include "utils.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <functional>
#include <iostream>
#include <numeric>
#include <string>
#include <vector>

using Clock = std::chrono::steady_clock;

namespace {

struct Stats {
    double mean;
    double median;
    double stddev;
    double ci95;
};

std::vector<uint8_t> makeMessage(size_t bytes) {
    std::vector<uint8_t> msg(bytes);
    for (size_t i = 0; i < bytes; ++i) msg[i] = static_cast<uint8_t>(i & 0xff);
    return msg;
}

Stats calcStats(std::vector<double> xs) {
    std::sort(xs.begin(), xs.end());
    const double sum = std::accumulate(xs.begin(), xs.end(), 0.0);
    const double mean = sum / static_cast<double>(xs.size());
    const double median = xs[xs.size() / 2];
    double var = 0.0;
    for (double x : xs) var += (x - mean) * (x - mean);
    var /= static_cast<double>(xs.size());
    const double stddev = std::sqrt(var);
    return {mean, median, stddev, 1.96 * stddev / std::sqrt(static_cast<double>(xs.size()))};
}

Stats bench(const std::function<void()>& op, int runs = 20, int inner = 5) {
    for (int i = 0; i < 3; ++i) op();
    std::vector<double> times;
    for (int r = 0; r < runs; ++r) {
        const auto t0 = Clock::now();
        for (int i = 0; i < inner; ++i) op();
        const auto t1 = Clock::now();
        times.push_back(std::chrono::duration<double, std::milli>(t1 - t0).count() / inner);
    }
    return calcStats(times);
}

void printRow(const std::string& algo, const std::string& op, const std::string& size,
              const Stats& s, size_t bytes_out = 0) {
    std::cout << algo << ',' << op << ',' << size << ','
              << s.mean << ',' << s.median << ',' << s.stddev << ',' << s.ci95 << ','
              << (1000.0 / s.mean) << ',' << bytes_out << '\n';
}

} // namespace

int main() {
    const auto base = std::filesystem::temp_directory_path() / "lab6_bench";
    std::filesystem::create_directories(base);

    const auto dsaPub = (base / "mldsa_pub.pem").string();
    const auto dsaPriv = (base / "mldsa_priv.pem").string();
    const auto dsa65Pub = (base / "mldsa65_pub.pem").string();
    const auto dsa65Priv = (base / "mldsa65_priv.pem").string();
    const auto kemPub = (base / "mlkem_pub.pem").string();
    const auto kemPriv = (base / "mlkem_priv.pem").string();
    const auto msgFile = (base / "msg.bin").string();
    const auto sigFile = (base / "sig.bin").string();
    const auto ctFile = (base / "ct.bin").string();
    const auto ssFile = (base / "ss.bin").string();
    const auto ss2File = (base / "ss2.bin").string();

    std::cout << "algorithm,operation,size,mean_ms,median_ms,stddev_ms,ci95_ms,ops_per_sec,bytes_out\n";

    printRow("ML-DSA-44", "keygen", "-", bench([&] {
                 mldsa::keygen(dsaPub, dsaPriv);
             }), 0);
    mldsa::keygen(dsaPub, dsaPriv);

    printRow("ML-DSA-65", "keygen", "-", bench([&] {
                 mldsa::keygen(dsa65Pub, dsa65Priv, mldsa::ParamSet::MLDSA65);
             }), 0);
    mldsa::keygen(dsa65Pub, dsa65Priv, mldsa::ParamSet::MLDSA65);

    const std::vector<std::pair<std::string, size_t>> sizes = {
        {"1KiB", 1024},
        {"16KiB", 16 * 1024},
        {"1MiB", 1024 * 1024},
        {"8MiB", 8 * 1024 * 1024},
    };

    for (const auto& [label, bytes] : sizes) {
        utils::writeFile(msgFile, makeMessage(bytes));
        printRow("ML-DSA-44", "sign", label, bench([&] {
                     mldsa::sign(dsaPriv, msgFile, sigFile);
                 }), std::filesystem::exists(sigFile) ? std::filesystem::file_size(sigFile) : 0);
        mldsa::sign(dsaPriv, msgFile, sigFile);
        printRow("ML-DSA-44", "verify", label, bench([&] {
                     mldsa::verify(dsaPub, msgFile, sigFile);
                 }), 0);

        printRow("ML-DSA-65", "sign", label, bench([&] {
                     mldsa::sign(dsa65Priv, msgFile, sigFile, mldsa::ParamSet::MLDSA65);
                 }), std::filesystem::exists(sigFile) ? std::filesystem::file_size(sigFile) : 0);
        mldsa::sign(dsa65Priv, msgFile, sigFile, mldsa::ParamSet::MLDSA65);
        printRow("ML-DSA-65", "verify", label, bench([&] {
                     mldsa::verify(dsa65Pub, msgFile, sigFile, mldsa::ParamSet::MLDSA65);
                 }), 0);
    }

    printRow("ML-KEM-512", "keygen", "-", bench([&] {
                 mlkem::keygen(kemPub, kemPriv);
             }), 0);
    mlkem::keygen(kemPub, kemPriv);

    printRow("ML-KEM-512", "encaps", "-", bench([&] {
                 mlkem::encaps(kemPub, ctFile, ssFile);
             }), std::filesystem::exists(ctFile) ? std::filesystem::file_size(ctFile) : 0);
    mlkem::encaps(kemPub, ctFile, ssFile);
    printRow("ML-KEM-512", "decaps", "-", bench([&] {
                 mlkem::decaps(kemPriv, ctFile, ss2File);
             }), std::filesystem::exists(ss2File) ? std::filesystem::file_size(ss2File) : 0);

    return 0;
}
