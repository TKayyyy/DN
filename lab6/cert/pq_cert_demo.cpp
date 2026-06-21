#include "mldsa.h"
#include "pqcert.h"
#include "utils.h"

#include <iostream>

int main() {
    try {
        std::cout << "~~ PQ Certificate Demo ML-DSA-44 ~~\n";

        mldsa::keygen("demo_ca_pub.pem", "demo_ca_priv.pem", mldsa::ParamSet::MLDSA44, "pem");
        mldsa::keygen("demo_alice_pub.pem", "demo_alice_priv.pem", mldsa::ParamSet::MLDSA44, "pem");

        const auto caPub = mldsa::loadPubKey("demo_ca_pub.pem");
        const auto caPriv = mldsa::loadPrivKey("demo_ca_priv.pem");
        const auto alicePub = mldsa::loadPubKey("demo_alice_pub.pem");

        const auto cert = pqcert::issueCertificate("Alice", alicePub, "PQ-CA-Demo", caPriv);
        pqcert::saveCertificate(cert, "demo_alice_cert.json");
        std::cout << "Certificate saved: demo_alice_cert.json\n";

        const auto loaded = pqcert::loadCertificate("demo_alice_cert.json");
        const bool valid = pqcert::verifyCertificate(loaded, caPub);
        std::cout << "Verify result: " << (valid ? "CERT VALID" : "CERT INVALID") << "\n";

        auto tampered = loaded;
        tampered.subject = "Mallory";
        std::cout << "Tamper check: " << pqcert::detectTampering(tampered, caPub) << "\n";

        std::cout << "Public key bytes: " << alicePub.size() << "\n";
        std::cout << "Signature base64 chars: " << cert.signatureB64.size() << "\n";
        return valid ? 0 : 1;
    } catch (const std::exception& ex) {
        std::cerr << "ERROR: " << ex.what() << "\n";
        return 1;
    }
}
