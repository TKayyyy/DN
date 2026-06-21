#include "mldsa.h"
#include "pqcert.h"
#include "test_common.h"

int main() {
    return runTest("PQ certificate", [] {
        const auto dir = makeTestDir("cert");
        const auto caPubFile = (dir / "ca_pub.pem").string();
        const auto caPrivFile = (dir / "ca_priv.pem").string();
        const auto subPubFile = (dir / "sub_pub.pem").string();
        const auto subPrivFile = (dir / "sub_priv.pem").string();
        const auto certFile = (dir / "alice_cert.json").string();

        mldsa::keygen(caPubFile, caPrivFile);
        mldsa::keygen(subPubFile, subPrivFile);
        const auto caPub = mldsa::loadPubKey(caPubFile);
        const auto caPriv = mldsa::loadPrivKey(caPrivFile);
        const auto subPub = mldsa::loadPubKey(subPubFile);

        auto cert = pqcert::issueCertificate("Alice", subPub, "PQ-CA", caPriv);
        pqcert::saveCertificate(cert, certFile);
        const auto loaded = pqcert::loadCertificate(certFile);
        requireTrue(pqcert::verifyCertificate(loaded, caPub), "valid cert failed");

        auto tamperedSubject = loaded;
        tamperedSubject.subject = "Mallory";
        requireFalse(pqcert::verifyCertificate(tamperedSubject, caPub), "tampered subject verified");

        auto tamperedKey = loaded;
        tamperedKey.publicKeyB64[5] = tamperedKey.publicKeyB64[5] == 'A' ? 'B' : 'A';
        requireFalse(pqcert::verifyCertificate(tamperedKey, caPub), "tampered public key verified");

        requireTrue(!pqcert::detectTampering(tamperedSubject, caPub).empty(),
                    "detectTampering did not report error");
    });
}
