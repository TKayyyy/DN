#include "ecdsa.h"
#include "rsa_pss.h"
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
    for (size_t i = 0; i < bytes; ++i) {
        msg[i] = static_cast<uint8_t>(i & 0xff);
    }
    return msg;
}

Stats calcStats(std::vector<double> xs) {
    std::sort(xs.begin(), xs.end());
    const double sum = std::accumulate(xs.begin(), xs.end(), 0.0);
    const double mean = sum / static_cast<double>(xs.size());
    const double median = xs[xs.size() / 2];
    double var = 0.0;
    for (double x : xs) {
        var += (x - mean) * (x - mean);
    }
    var /= static_cast<double>(xs.size());
    const double stddev = std::sqrt(var);
    return {mean, median, stddev, 1.96 * stddev / std::sqrt(static_cast<double>(xs.size()))};
}

Stats bench(const std::function<void()>& op, int runs, int inner) {
    for (int i = 0; i < 3; ++i) {
        op();
    }

    std::vector<double> times;
    for (int r = 0; r < runs; ++r) {
        const auto t0 = Clock::now();
        for (int i = 0; i < inner; ++i) {
            op();
        }
        const auto t1 = Clock::now();
        const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count() / inner;
        times.push_back(ms);
    }
    return calcStats(times);
}

void printRow(const std::string& algo, const std::string& op, const std::string& size,
              const Stats& stats) {
    const double ops = 1000.0 / stats.mean;
    std::cout << algo << ',' << op << ',' << size << ','
              << stats.mean << ',' << stats.median << ','
              << stats.stddev << ',' << stats.ci95 << ',' << ops << '\n';
}

} // namespace

int main() {
    const auto base = std::filesystem::temp_directory_path() / "lab5_bench";
    std::filesystem::create_directories(base);

    const auto epub = (base / "ecdsa_pub.pem").string();
    const auto epriv = (base / "ecdsa_priv.pem").string();
    const auto e384pub = (base / "ecdsa_p384_pub.pem").string();
    const auto e384priv = (base / "ecdsa_p384_priv.pem").string();
    const auto rpub = (base / "rsa_pub.pem").string();
    const auto rpriv = (base / "rsa_priv.pem").string();
    const auto msgFile = (base / "msg.bin").string();
    const auto sigFile = (base / "sig.bin").string();

    std::cout << "algorithm,operation,size,mean_ms,median_ms,stddev_ms,ci95_ms,ops_per_sec\n";

    printRow("ECDSA-P256", "keygen", "-", bench([&] {
                 ecdsa::keygen(epub, epriv, ecdsa::Curve::P256, "pem");
             }, 10, 1));
    ecdsa::keygen(epub, epriv, ecdsa::Curve::P256, "pem");

    printRow("ECDSA-P384", "keygen", "-", bench([&] {
                 ecdsa::keygen(e384pub, e384priv, ecdsa::Curve::P384, "pem");
             }, 10, 1));
    ecdsa::keygen(e384pub, e384priv, ecdsa::Curve::P384, "pem");

    printRow("RSA-PSS-3072", "keygen", "-", bench([&] {
                 rsapss::keygen(rpub, rpriv, 3072, "pem");
             }, 5, 1));
    rsapss::keygen(rpub, rpriv, 3072, "pem");

    const std::vector<std::pair<std::string, size_t>> sizes = {
        {"1KiB", 1024},
        {"16KiB", 16 * 1024},
        {"1MiB", 1024 * 1024},
        {"8MiB", 8 * 1024 * 1024},
    };

    for (const auto& [label, bytes] : sizes) {
        utils::writeFile(msgFile, makeMessage(bytes));

        printRow("ECDSA-P256", "sign", label, bench([&] {
                     ecdsa::sign(epriv, msgFile, sigFile, ecdsa::Curve::P256, "sha256", "raw");
                 }, 20, 5));
        ecdsa::sign(epriv, msgFile, sigFile, ecdsa::Curve::P256, "sha256", "raw");
        printRow("ECDSA-P256", "verify", label, bench([&] {
                     ecdsa::verify(epub, msgFile, sigFile, ecdsa::Curve::P256, "sha256", "raw");
                 }, 20, 5));

        printRow("ECDSA-P384", "sign", label, bench([&] {
                     ecdsa::sign(e384priv, msgFile, sigFile, ecdsa::Curve::P384, "sha384", "raw");
                 }, 20, 5));
        ecdsa::sign(e384priv, msgFile, sigFile, ecdsa::Curve::P384, "sha384", "raw");
        printRow("ECDSA-P384", "verify", label, bench([&] {
                     ecdsa::verify(e384pub, msgFile, sigFile, ecdsa::Curve::P384, "sha384", "raw");
                 }, 20, 5));

        printRow("RSA-PSS-3072", "sign", label, bench([&] {
                     rsapss::sign(rpriv, msgFile, sigFile, "sha256", "raw");
                 }, 20, 3));
        rsapss::sign(rpriv, msgFile, sigFile, "sha256", "raw");
        printRow("RSA-PSS-3072", "verify", label, bench([&] {
                     rsapss::verify(rpub, msgFile, sigFile, "sha256", "raw");
                 }, 20, 3));
    }

    return 0;
}
