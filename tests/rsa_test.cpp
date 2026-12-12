#include "RSACrypto.h"
#include <NTL/ZZ.h>
#include <filesystem>
#include <iostream>

int main() {
    constexpr int bits = 2048;
    NTL::ZZ p;
    NTL::ZZ q;
    NTL::GenPrime(p, bits / 2);
    do {
        NTL::GenPrime(q, bits / 2);
    } while (p == q || NTL::NumBits(p * q) != bits);

    RSAKeyManager keys;
    if (!keys.generateRSAKeyPair(BigInt(p), BigInt(q), bits) || !keys.saveRSAKeys("local-test", bits)) {
        std::cout << "FAIL RSA ephemeral key setup\n";
        return 1;
    }
    std::string publicKey;
    std::string privateKey;
    for (const auto& file : std::filesystem::recursive_directory_iterator("rsa_keys")) {
        if (file.path().filename() == "local-test_public_2048.txt") publicKey = file.path().string();
        if (file.path().filename() == "local-test_private_2048.txt") privateKey = file.path().string();
    }
    if (publicKey.empty() || privateKey.empty()) {
        std::cout << "FAIL RSA ephemeral key lookup\n";
        return 1;
    }
    RSACrypto crypto;
    const std::string message = "3FA local round-trip test";
    const auto ciphertext = crypto.encrypt(message, publicKey);
    const bool success = !ciphertext.empty() && ciphertext != message && crypto.decrypt(ciphertext, privateKey) == message;
    std::cout << (success ? "PASS" : "FAIL") << " RSA 2048-bit synthetic text round trip\n";
    return success ? 0 : 1;
}
