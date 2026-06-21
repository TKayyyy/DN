#include "mldsa.h"
#include "mlkem.h"
#include "test_common.h"

#include <vector>

int main() {
    return runTest("batch ML-DSA/ML-KEM", [] {
        const auto dir = makeTestDir("batch");
        const auto pub = (dir / "pub.pem").string();
        const auto priv = (dir / "priv.pem").string();
        mldsa::keygen(pub, priv);

        std::vector<std::pair<std::string, std::string>> pairs;
        for (int i = 0; i < 5; ++i) {
            const auto msg = (dir / ("msg" + std::to_string(i) + ".bin")).string();
            const auto sig = (dir / ("sig" + std::to_string(i) + ".bin")).string();
            utils::writeTextFile(msg, "batch message " + std::to_string(i));
            mldsa::sign(priv, msg, sig);
            pairs.push_back({msg, sig});
        }
        requireTrue(mldsa::batchVerify(pub, pairs) == 5, "all-valid batch failed");
        utils::writeTextFile(pairs[2].first, "tampered");
        requireTrue(mldsa::batchVerify(pub, pairs) == 3 + 1, "tampered batch count failed");

        const auto kpub = (dir / "kpub.pem").string();
        const auto kpriv = (dir / "kpriv.pem").string();
        const auto ct = (dir / "ct.bin").string();
        const auto ss = (dir / "ss.bin").string();
        mlkem::keygen(kpub, kpriv);
        mlkem::encaps(kpub, ct, ss);
        requireTrue(mlkem::batchDecaps(kpriv, ct, 10) == 10, "batch decaps failed");
    });
}
