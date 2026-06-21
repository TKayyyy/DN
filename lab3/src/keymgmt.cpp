#include "keymgmt.h"

#include "utils.h"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <sstream>
#include <stdexcept>

namespace keymgmt {

namespace {

using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

void check_key_bits(int bits) {
    if (bits != 3072 && bits != 4096) throw std::runtime_error("Key size must be 3072 or 4096 bits");
}

BioPtr bio_file(const std::string& path, const char* mode, const std::string& label) {
    BIO* bio = BIO_new_file(path.c_str(), mode);
    if (!bio) throw std::runtime_error("Cannot open key file: " + path + " (" + label + ")");
    return BioPtr(bio, BIO_free);
}

} 

RSAKeyPair generate_key_pair(int bits) {
    check_key_bits(bits);
    PKeyPtr params(nullptr, EVP_PKEY_free);
    PKeyPtr key(nullptr, EVP_PKEY_free);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) <= 0) {
        throw std::runtime_error("RSA key generation setup failed");
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) <= 0) throw std::runtime_error("RSA key generation failed");
    key.reset(raw);

    // OpenSSL stores both public and private parts in the generated key.
    RSAKeyPair pair;
    EVP_PKEY_up_ref(key.get());
    pair.public_key.reset(key.get());
    pair.private_key = std::move(key);
    return pair;
}

PKeyPtr load_public_key_pem(const std::string& path) {
    auto bio = bio_file(path, "rb", "public");
    EVP_PKEY* key = PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr);
    if (!key) throw std::runtime_error("Cannot open key file: " + path);
    return PKeyPtr(key, EVP_PKEY_free);
}

PKeyPtr load_private_key_pem(const std::string& path) {
    auto bio = bio_file(path, "rb", "private");
    EVP_PKEY* key = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    if (!key) throw std::runtime_error("Cannot open key file: " + path);
    return PKeyPtr(key, EVP_PKEY_free);
}

void save_public_key_pem(EVP_PKEY* key, const std::string& path) {
    auto bio = bio_file(path, "wb", "public");
    if (PEM_write_bio_PUBKEY(bio.get(), key) != 1) throw std::runtime_error("Cannot write public PEM");
}

void save_private_key_pem(EVP_PKEY* key, const std::string& path) {
    auto bio = bio_file(path, "wb", "private");
    if (PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw std::runtime_error("Cannot write private PEM");
    }
}

void save_public_key_der(EVP_PKEY* key, const std::string& path) {
    auto bio = bio_file(path, "wb", "public der");
    if (i2d_PUBKEY_bio(bio.get(), key) != 1) throw std::runtime_error("Cannot write public DER");
}

void save_private_key_der(EVP_PKEY* key, const std::string& path) {
    auto bio = bio_file(path, "wb", "private der");
    if (i2d_PrivateKey_bio(bio.get(), key) != 1) throw std::runtime_error("Cannot write private DER");
}

void save_key_metadata(int bits, const std::string& path) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"creation_time\": \"" << utils::now_utc_iso8601() << "\",\n"
        << "  \"modulus_bits\": " << bits << ",\n"
        << "  \"hash\": \"SHA-256\",\n"
        << "  \"padding\": \"OAEP\",\n"
        << "  \"mgf\": \"MGF1-SHA256\"\n"
        << "}\n";
    utils::write_text(path, oss.str());
}

int modulus_bits(EVP_PKEY* key) {
    return EVP_PKEY_get_bits(key);
}

void save_keypair_all(EVP_PKEY* key, int bits, const std::string& pub_path, const std::string& priv_path) {
    save_public_key_pem(key, pub_path);
    save_private_key_pem(key, priv_path);
    save_public_key_der(key, utils::replace_extension(pub_path, ".der"));
    save_private_key_der(key, utils::replace_extension(priv_path, ".der"));
    save_key_metadata(bits, utils::dirname_of(pub_path) + "/key_metadata.json");
}

} // namespace keymgmt
