#include "pqcert.h"
#include "utils.h"

#include <sstream>
#include <stdexcept>

namespace pqcert {

std::string buildSigningPayload(const Certificate& cert) {
    std::ostringstream oss;
    oss << "algorithm=" << cert.algorithm << '\n'
        << "issuer=" << cert.issuer << '\n'
        << "not_after=" << cert.notAfter << '\n'
        << "not_before=" << cert.notBefore << '\n'
        << "public_key=" << cert.publicKeyB64 << '\n'
        << "subject=" << cert.subject << '\n';
    return oss.str();
}

Certificate issueCertificate(const std::string& subjectName,
                             const std::vector<uint8_t>& subjectPubKey,
                             const std::string& issuerName,
                             const std::vector<uint8_t>& caPrivKey,
                             mldsa::ParamSet param) {
    Certificate cert;
    cert.subject = subjectName;
    cert.issuer = issuerName;
    cert.publicKeyB64 = utils::toBase64(subjectPubKey);
    cert.algorithm = mldsa::algoLabel(param);
    cert.notBefore = utils::nowISO8601();
    cert.notAfter = utils::futureISO8601(365);

    const auto payloadText = buildSigningPayload(cert);
    const std::vector<uint8_t> payload(payloadText.begin(), payloadText.end());
    cert.signatureB64 = utils::toBase64(mldsa::signBytes(caPrivKey, payload, param));
    return cert;
}

std::string toJson(const Certificate& cert) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"subject\": \"" << utils::jsonEscape(cert.subject) << "\",\n"
        << "  \"issuer\": \"" << utils::jsonEscape(cert.issuer) << "\",\n"
        << "  \"algorithm\": \"" << utils::jsonEscape(cert.algorithm) << "\",\n"
        << "  \"not_before\": \"" << utils::jsonEscape(cert.notBefore) << "\",\n"
        << "  \"not_after\": \"" << utils::jsonEscape(cert.notAfter) << "\",\n"
        << "  \"public_key_b64\": \"" << utils::jsonEscape(cert.publicKeyB64) << "\",\n"
        << "  \"signature_b64\": \"" << utils::jsonEscape(cert.signatureB64) << "\"\n"
        << "}\n";
    return oss.str();
}

bool saveCertificate(const Certificate& cert, const std::string& path) {
    return utils::writeTextFile(path, toJson(cert));
}

Certificate loadCertificate(const std::string& path) {
    const auto raw = utils::readFile(path);
    const std::string json(raw.begin(), raw.end());
    Certificate cert;
    cert.subject = utils::jsonGetString(json, "subject");
    cert.issuer = utils::jsonGetString(json, "issuer");
    cert.algorithm = utils::jsonGetString(json, "algorithm");
    cert.notBefore = utils::jsonGetString(json, "not_before");
    cert.notAfter = utils::jsonGetString(json, "not_after");
    cert.publicKeyB64 = utils::jsonGetString(json, "public_key_b64");
    cert.signatureB64 = utils::jsonGetString(json, "signature_b64");
    return cert;
}

bool verifyCertificate(const Certificate& cert,
                       const std::vector<uint8_t>& caPubKey,
                       mldsa::ParamSet param) {
    if (cert.algorithm != mldsa::algoLabel(param)) return false;
    const auto signature = utils::fromBase64(cert.signatureB64);
    const auto payloadText = buildSigningPayload(cert);
    const std::vector<uint8_t> payload(payloadText.begin(), payloadText.end());
    return mldsa::verifyBytes(caPubKey, payload, signature, param);
}

std::string detectTampering(const Certificate& cert,
                            const std::vector<uint8_t>& caPubKey,
                            mldsa::ParamSet param) {
    try {
        if (verifyCertificate(cert, caPubKey, param)) return "";
        return "certificate signature invalid: subject/public key/metadata may have been modified";
    } catch (const std::exception& ex) {
        return std::string("certificate parse/verify error: ") + ex.what();
    }
}

} // namespace pqcert
