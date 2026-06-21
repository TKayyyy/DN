#pragma once

#include "mldsa.h"

#include <cstdint>
#include <string>
#include <vector>

namespace pqcert {

struct Certificate {
    std::string subject;
    std::string issuer;
    std::string publicKeyB64;
    std::string signatureB64;
    std::string algorithm;
    std::string notBefore;
    std::string notAfter;
};

Certificate issueCertificate(const std::string& subjectName,
                             const std::vector<uint8_t>& subjectPubKey,
                             const std::string& issuerName,
                             const std::vector<uint8_t>& caPrivKey,
                             mldsa::ParamSet param = mldsa::ParamSet::MLDSA44);

bool saveCertificate(const Certificate& cert, const std::string& path);
Certificate loadCertificate(const std::string& path);

bool verifyCertificate(const Certificate& cert,
                       const std::vector<uint8_t>& caPubKey,
                       mldsa::ParamSet param = mldsa::ParamSet::MLDSA44);

std::string detectTampering(const Certificate& cert,
                            const std::vector<uint8_t>& caPubKey,
                            mldsa::ParamSet param = mldsa::ParamSet::MLDSA44);

std::string buildSigningPayload(const Certificate& cert);
std::string toJson(const Certificate& cert);

} // namespace pqcert
