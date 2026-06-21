#include "ecdsa.h"
#include "rsa_pss.h"
#include "test_common.h"

#include <functional>

int main() {
    return runTest("ECDSA-P256", [] {
        const auto dir = makeTestDir("ecdsa");
        const auto pub = (dir / "pub.pem").string();
        const auto priv = (dir / "priv.pem").string();
        const auto msg = (dir / "msg.bin").string();
        const auto sig = (dir / "sig.der").string();
        const auto sig2 = (dir / "sig2.der").string();
        const auto tamperedMsg = (dir / "tampered.bin").string();
        const auto tamperedSig = (dir / "tampered.sig").string();

        requireTrue(ecdsa::keygen(pub, priv, ecdsa::Curve::P256, "pem"), "keygen failed");
        requireTrue(utils::writeTextFile(msg, "Hello ECDSA deterministic nonce"), "write msg failed");
        requireTrue(ecdsa::sign(priv, msg, sig, ecdsa::Curve::P256, "sha256", "raw"), "sign failed");
        requireTrue(ecdsa::verify(pub, msg, sig, ecdsa::Curve::P256, "sha256", "raw"), "valid signature failed");

        requireTrue(ecdsa::sign(priv, msg, sig2, ecdsa::Curve::P256, "sha256", "raw"), "second sign failed");
        requireTrue(utils::readFile(sig) == utils::readFile(sig2), "RFC6979 signature should be deterministic");

        utils::writeTextFile(tamperedMsg, "Hello ECDSA modified message");
        requireFalse(ecdsa::verify(pub, tamperedMsg, sig, ecdsa::Curve::P256, "sha256", "raw"),
                     "tampered message verified");

        auto bad = utils::readFile(sig);
        bad[bad.size() / 2] ^= 0x01;
        utils::writeFile(tamperedSig, bad);
        requireFalse(ecdsa::verify(pub, msg, tamperedSig, ecdsa::Curve::P256, "sha256", "raw"),
                     "tampered signature verified");

        const auto pub2 = (dir / "pub2.pem").string();
        const auto priv2 = (dir / "priv2.pem").string();
        ecdsa::keygen(pub2, priv2, ecdsa::Curve::P256, "pem");
        requireFalse(ecdsa::verify(pub2, msg, sig, ecdsa::Curve::P256, "sha256", "raw"),
                     "wrong public key verified");

        const auto rsaPub = (dir / "rsa_pub.pem").string();
        const auto rsaPriv = (dir / "rsa_priv.pem").string();
        rsapss::keygen(rsaPub, rsaPriv, 3072, "pem");
        bool wrongTypeThrows = false;
        try {
            ecdsa::verify(rsaPub, msg, sig, ecdsa::Curve::P256, "sha256", "raw");
        } catch (...) {
            wrongTypeThrows = true;
        }
        requireTrue(wrongTypeThrows, "RSA key accepted for ECDSA");

        const auto b64 = (dir / "sig.b64").string();
        ecdsa::sign(priv, msg, b64, ecdsa::Curve::P256, "sha256", "base64");
        requireTrue(ecdsa::verify(pub, msg, b64, ecdsa::Curve::P256, "sha256", "base64"),
                    "base64 verify failed");
    });
}
