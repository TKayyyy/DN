#include "hashtool/x509_certificate_tool.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {

struct BioDeleter {
    void operator()(BIO* bio) const { BIO_free(bio); }
};

struct X509Deleter {
    void operator()(X509* cert) const { X509_free(cert); }
};

struct PKeyDeleter {
    void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};

using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using PKeyPtr = std::unique_ptr<EVP_PKEY, PKeyDeleter>;

X509Ptr load_certificate(const std::string& path) {
    BioPtr bio(BIO_new_file(path.c_str(), "rb"));
    if (!bio) {
        throw std::runtime_error("Cannot open certificate: " + path);
    }

    X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    if (!cert) {
        throw std::runtime_error("Cannot parse PEM X.509 certificate: " + path);
    }
    return X509Ptr(cert);
}

std::string x509_name_to_string(X509_NAME* name) {
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio) {
        throw std::runtime_error("Cannot allocate BIO");
    }

    if (X509_NAME_print_ex(bio.get(), name, 0, XN_FLAG_RFC2253) < 0) {
        return "unprintable";
    }
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    return mem ? std::string(mem->data, mem->length) : std::string{};
}

std::string asn1_time_to_string(const ASN1_TIME* time) {
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio) {
        throw std::runtime_error("Cannot allocate BIO");
    }

    if (ASN1_TIME_print(bio.get(), time) != 1) {
        return "unprintable";
    }

    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    return mem ? std::string(mem->data, mem->length) : std::string{};
}

void print_extension(X509* cert, int nid, const std::string& label) {
    int index = X509_get_ext_by_NID(cert, nid, -1);
    if (index < 0) {
        std::cout << label << ": <not present>\n";
        return;
    }

    X509_EXTENSION* ext = X509_get_ext(cert, index);
    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio || X509V3_EXT_print(bio.get(), ext, 0, 0) != 1) {
        std::cout << label << ": <unprintable>\n";
        return;
    }

    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    std::cout << label << ": " << (mem ? std::string(mem->data, mem->length) : "") << "\n";
}

void print_public_key(EVP_PKEY* key) {
    if (!key) {
        std::cout << "Public Key: <missing>\n";
        return;
    }

    int type = EVP_PKEY_base_id(key);
    std::cout << "Public Key Algorithm: " << OBJ_nid2ln(type) << "\n";

    if (type == EVP_PKEY_RSA) {
        std::cout << "Public Key Bits: " << EVP_PKEY_bits(key) << "\n";
    } else if (type == EVP_PKEY_EC) {
        std::cout << "Public Key Bits: " << EVP_PKEY_bits(key) << "\n";
    } else {
        std::cout << "Public Key Bits: " << EVP_PKEY_bits(key) << "\n";
    }
}

void print_signature_algorithm(X509* cert) {
    int nid = X509_get_signature_nid(cert);
    std::cout << "Signature Algorithm: " << OBJ_nid2ln(nid) << "\n";
}

void print_tbs_status(X509* cert) {
    unsigned char* der = nullptr;
    int len = i2d_re_X509_tbs(cert, &der);
    if (len <= 0) {
        std::cout << "TBS Structure: invalid or not encodable\n";
        OPENSSL_free(der);
        return;
    }

    std::cout << "TBS Structure: DER encodable, length = " << len << " bytes\n";
    OPENSSL_free(der);
}

} // namespace

bool inspect_certificate(const CertificateOptions& opts) {
    try {
        X509Ptr cert = load_certificate(opts.cert_path);
        PKeyPtr subject_key(X509_get_pubkey(cert.get()));

        std::cout << "Certificate: " << opts.cert_path << "\n";
        std::cout << "Subject: " << x509_name_to_string(X509_get_subject_name(cert.get())) << "\n";
        std::cout << "Issuer: " << x509_name_to_string(X509_get_issuer_name(cert.get())) << "\n";
        print_public_key(subject_key.get());
        print_signature_algorithm(cert.get());
        std::cout << "Not Before: " << asn1_time_to_string(X509_get0_notBefore(cert.get())) << "\n";
        std::cout << "Not After: " << asn1_time_to_string(X509_get0_notAfter(cert.get())) << "\n";
        print_extension(cert.get(), NID_key_usage, "Key Usage");
        print_extension(cert.get(), NID_subject_alt_name, "Subject Alternative Names");
        print_tbs_status(cert.get());

        if (!opts.verify_signature) {
            return true;
        }

        if (opts.issuer_path.empty()) {
            std::cerr << "Verification: issuer certificate not provided; failing closed.\n";
            return false;
        }

        X509Ptr issuer = load_certificate(opts.issuer_path);
        PKeyPtr issuer_key(X509_get_pubkey(issuer.get()));
        if (!issuer_key) {
            std::cerr << "Verification: issuer public key missing; failing closed.\n";
            return false;
        }

        int ok = X509_verify(cert.get(), issuer_key.get());
        if (ok == 1) {
            std::cout << "Verification: signature valid with issuer public key\n";
            return true;
        }

        std::cerr << "Verification: signature invalid; failing closed.\n";
        return false;
    } catch (const std::exception& e) {
        std::cerr << "Certificate error: " << e.what() << "\n";
        return false;
    }
}
