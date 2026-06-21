#include "keymgmt.h"
#include "rsa_oaep.h"

#include <cassert>
#include <iostream>

int main() {
    auto pair = keymgmt::generate_key_pair(3072);
    std::vector<uint8_t> msg{'L', 'a', 'b', '3'};
    auto ct = rsa_oaep::encrypt(msg, pair.public_key.get(), "label");
    auto pt = rsa_oaep::decrypt(ct, pair.private_key.get(), "label");
    assert(pt == msg);
    assert(rsa_oaep::check_plaintext_limit(318, 3072));
    assert(!rsa_oaep::check_plaintext_limit(319, 3072));
    std::cout << "[PASS] RSA-OAEP\n";
    return 0;
}
