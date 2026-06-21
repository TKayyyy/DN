#include "ecdsa.h"
#include "rsa_pss.h"
#include "test_common.h"

#include <functional>
#include <vector>

int main() {
    return runTest("batch verification", [] {
        const auto dir = makeTestDir("batch");

        const auto epub = (dir / "ecdsa_pub.pem").string();
        const auto epriv = (dir / "ecdsa_priv.pem").string();
        ecdsa::keygen(epub, epriv, ecdsa::Curve::P256, "pem");

        std::vector<std::pair<std::string, std::string>> ePairs;
        for (int i = 0; i < 3; ++i) {
            const auto msg = (dir / ("emsg" + std::to_string(i) + ".bin")).string();
            const auto sig = (dir / ("esig" + std::to_string(i) + ".bin")).string();
            utils::writeTextFile(msg, "ECDSA batch message " + std::to_string(i));
            ecdsa::sign(epriv, msg, sig, ecdsa::Curve::P256, "sha256", "raw");
            ePairs.push_back({msg, sig});
        }
        requireTrue(ecdsa::batchVerify(epub, ePairs, ecdsa::Curve::P256, "sha256", "raw") == 3,
                    "ECDSA all-valid batch failed");
        utils::writeTextFile(ePairs[1].first, "tampered");
        requireTrue(ecdsa::batchVerify(epub, ePairs, ecdsa::Curve::P256, "sha256", "raw") == 2,
                    "ECDSA tampered batch failed");

        const auto rpub = (dir / "rsa_pub.pem").string();
        const auto rpriv = (dir / "rsa_priv.pem").string();
        rsapss::keygen(rpub, rpriv, 3072, "pem");

        std::vector<std::pair<std::string, std::string>> rPairs;
        for (int i = 0; i < 3; ++i) {
            const auto msg = (dir / ("rmsg" + std::to_string(i) + ".bin")).string();
            const auto sig = (dir / ("rsig" + std::to_string(i) + ".bin")).string();
            utils::writeTextFile(msg, "RSA batch message " + std::to_string(i));
            rsapss::sign(rpriv, msg, sig, "sha256", "raw");
            rPairs.push_back({msg, sig});
        }
        requireTrue(rsapss::batchVerify(rpub, rPairs, "sha256", "raw") == 3,
                    "RSA all-valid batch failed");
        utils::writeTextFile(rPairs[2].first, "tampered");
        requireTrue(rsapss::batchVerify(rpub, rPairs, "sha256", "raw") == 2,
                    "RSA tampered batch failed");
    });
}
