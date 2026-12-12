#include "kuznechik_constants.h"
#include "stribog.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

std::vector<uint8_t> bytes(const std::string& hex) {
    std::vector<uint8_t> result;
    for (size_t i = 0; i < hex.size(); i += 2) result.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return result;
}

int main() {
    KuznechikConstants engine;
    Block128 roundKeys[10];
    engine.compute_round_keys(bytes("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"), roundKeys);
    const auto plaintext = bytes("1122334455667700ffeeddccbbaa9988");
    const auto ciphertext = bytes("7f679d90bebc24305a468d42b9d4edcd");
    Block128 block;
    block.set_all_bytes(plaintext.data());
    std::array<uint8_t, 16> actual{};
    engine.encrypt_block(block, roundKeys);
    block.get_all_bytes(actual.data());
    const bool encoded = std::equal(actual.begin(), actual.end(), ciphertext.begin());
    engine.decrypt_block(block, roundKeys);
    block.get_all_bytes(actual.data());
    const bool decoded = std::equal(actual.begin(), actual.end(), plaintext.begin());
    std::string m1 = "012345678901234567890123456789012345678901234567890123456789012";
    std::reverse(m1.begin(), m1.end());
    std::array<uint8_t, 64> hash{};
    hash_512(reinterpret_cast<const uint8_t*>(m1.data()), m1.size() * 8, hash.data());
    const auto expected = bytes("486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b");
    const bool hashed = std::equal(hash.begin(), hash.end(), expected.begin());
    for (const auto& test : {std::pair{"Kuznechik block encrypt", encoded}, {"Kuznechik block decrypt", decoded}, {"Stribog RFC 6986 hash", hashed}}) {
        std::cout << (test.second ? "PASS " : "FAIL ") << test.first << '\n';
    }
    return encoded && decoded && hashed ? 0 : 1;
}
