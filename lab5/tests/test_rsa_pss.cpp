#include "rsa_pss.h"
#include "test_common.h"

#include <functional>

int main() {
    return runTest("RSA-PSS-3072", [] {
        const auto dir = makeTestDir("rsa_pss");
        const auto pub = (dir / "pub.pem").string();
        const auto priv = (dir / "priv.pem").string();
        const auto msg = (dir / "msg.bin").string();
        const auto sig = (dir / "sig.bin").string();
        const auto sig2 = (dir / "sig2.bin").string();
        const auto tamperedMsg = (dir / "tampered.bin").string();
        const auto tamperedSig = (dir / "tampered.sig").string();

        requireTrue(rsapss::keygen(pub, priv, 3072, "pem"), "keygen failed");
        requireTrue(utils::writeTextFile(msg, "Hello RSA-PSS randomized salt"), "write msg failed");
        requireTrue(rsapss::sign(priv, msg, sig, "sha256", "raw"), "sign failed");
        requireTrue(rsapss::verify(pub, msg, sig, "sha256", "raw"), "valid signature failed");

        rsapss::sign(priv, msg, sig2, "sha256", "raw");
        requireTrue(utils::readFile(sig) != utils::readFile(sig2), "PSS signatures should differ because salt is random");
        requireTrue(rsapss::verify(pub, msg, sig2, "sha256", "raw"), "second signature failed");

        utils::writeTextFile(tamperedMsg, "Hello RSA-PSS modified message");
        requireFalse(rsapss::verify(pub, tamperedMsg, sig, "sha256", "raw"), "tampered message verified");

        auto bad = utils::readFile(sig);
        bad[bad.size() / 2] ^= 0x01;
        utils::writeFile(tamperedSig, bad);
        requireFalse(rsapss::verify(pub, msg, tamperedSig, "sha256", "raw"),
                     "tampered signature verified");

        const auto pub2 = (dir / "pub2.pem").string();
        const auto priv2 = (dir / "priv2.pem").string();
        rsapss::keygen(pub2, priv2, 3072, "pem");
        requireFalse(rsapss::verify(pub2, msg, sig, "sha256", "raw"),
                     "wrong public key verified");

        bool badHashThrows = false;
        try {
            rsapss::verify(pub, msg, sig, "md5", "raw");
        } catch (...) {
            badHashThrows = true;
        }
        requireTrue(badHashThrows, "unsupported hash did not throw");
    });
}
