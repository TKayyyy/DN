#include "hybrid.h"
#include "keymgmt.h"

#include <cassert>
#include <iostream>

int main() {
    auto pair = keymgmt::generate_key_pair(3072);
    std::vector<uint8_t> msg(4096, 0x5a);
    auto env = hybrid::encrypt_to_bytes(msg, pair.public_key.get(), "lab3");
    assert(hybrid::looks_like_envelope(env));
    auto pt = hybrid::decrypt_from_bytes(env, pair.private_key.get(), "lab3");
    assert(pt == msg);
    std::cout << "[PASS] Hybrid envelope\n";
    return 0;
}
