#include "mldsa.h"
#include "test_common.h"

int main() {
    return runTest("ML-DSA-44", [] {
        const auto dir = makeTestDir("mldsa");
        const auto pub = (dir / "pub.pem").string();
        const auto priv = (dir / "priv.pem").string();
        const auto msg = (dir / "msg.bin").string();
        const auto sig = (dir / "sig.bin").string();
        const auto sig2 = (dir / "sig2.bin").string();

        mldsa::keygen(pub, priv);
        utils::writeTextFile(msg, "hello ML-DSA");
        mldsa::sign(priv, msg, sig);
        requireTrue(mldsa::verify(pub, msg, sig), "valid ML-DSA signature failed");

        mldsa::sign(priv, msg, sig2);
        requireTrue(mldsa::verify(pub, msg, sig2), "second valid ML-DSA signature failed");

        const auto badMsg = (dir / "bad_msg.bin").string();
        utils::writeTextFile(badMsg, "modified");
        requireFalse(mldsa::verify(pub, badMsg, sig), "modified message verified");

        auto badSig = utils::readFile(sig);
        badSig[badSig.size() / 2] ^= 0x01;
        const auto badSigFile = (dir / "bad_sig.bin").string();
        utils::writeFile(badSigFile, badSig);
        requireFalse(mldsa::verify(pub, msg, badSigFile), "modified signature verified");

        const auto pub2 = (dir / "pub2.pem").string();
        const auto priv2 = (dir / "priv2.pem").string();
        mldsa::keygen(pub2, priv2);
        requireFalse(mldsa::verify(pub2, msg, sig), "wrong public key verified");
    });
}
