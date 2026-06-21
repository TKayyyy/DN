#pragma once

#include <string>

struct CertificateOptions {
    std::string cert_path;
    std::string issuer_path;
    bool verify_signature = false;
};

bool inspect_certificate(const CertificateOptions& opts);

