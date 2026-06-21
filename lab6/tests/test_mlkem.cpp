#include "mlkem.h"
#include "test_common.h"

int main() {
    return runTest("ML-KEM-512", [] {
        const auto dir = makeTestDir("mlkem");
        const auto pub = (dir / "pub.pem").string();
        const auto priv = (dir / "priv.pem").string();
        const auto ct = (dir / "ct.bin").string();
        const auto ss1 = (dir / "ss1.bin").string();
        const auto ss2 = (dir / "ss2.bin").string();

        mlkem::keygen(pub, priv);
        mlkem::encaps(pub, ct, ss1);
        mlkem::decaps(priv, ct, ss2);
        requireTrue(mlkem::compareSharedSecrets(ss1, ss2), "shared secrets did not match");

        auto badCt = utils::readFile(ct);
        badCt[badCt.size() / 2] ^= 0x01;
        const auto badCtFile = (dir / "bad_ct.bin").string();
        const auto badSs = (dir / "bad_ss.bin").string();
        utils::writeFile(badCtFile, badCt);
        mlkem::decaps(priv, badCtFile, badSs);
        requireFalse(mlkem::compareSharedSecrets(ss1, badSs),
                     "tampered ciphertext produced original shared secret");
    });
}
