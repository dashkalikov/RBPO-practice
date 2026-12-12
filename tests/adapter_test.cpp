#include "kuznechikencryption.h"
#include "striboghash.h"
#include <algorithm>
#include <iostream>

int main() {
    int passed = 0;
    int attempted = 0;
    auto verify = [&](const char* name, bool ok) {
        ++attempted;
        passed += ok;
        std::cout << (ok ? "PASS " : "FAIL ") << name << '\n';
    };

    KuznechikEncryption crypto;
    const QByteArray key = QByteArray::fromHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    const auto text = QString::fromUtf8(u8"Проверка 3FA");
    const auto encryptedText = crypto.encryptText(text, key);
    verify("Kuznechik UTF-8 round trip", !encryptedText.isEmpty() && crypto.decryptText(encryptedText, key) == text);
    const auto sample = QByteArray::fromHex("004142feff");
    const auto encryptedBytes = crypto.encrypt(sample, key);
    verify("Kuznechik binary round trip", !encryptedBytes.isEmpty() && crypto.decrypt(encryptedBytes, key) == sample);
    verify("Kuznechik generated key length", crypto.generateKey().size() == 32);
    verify("Kuznechik empty value round trip", crypto.decrypt(crypto.encrypt({}, key), key).isEmpty());
    verify("Kuznechik RFC 7801 aligned block encryption", crypto.encrypt(QByteArray::fromHex("1122334455667700ffeeddccbbaa9988"), key)
           == QByteArray::fromHex("7f679d90bebc24305a468d42b9d4edcd"));

#ifdef PIKOV_BLOCK_BOUNDARIES
    // Fixed regression cases at and around the two block boundaries.
    struct BlockCase {
        int plaintextLength;
        int ciphertextLength;
        const char* label;
    };
    const BlockCase blockCases[] = {
        {1, 16, "Kuznechik 1-byte round trip and ciphertext length"},
        {15, 16, "Kuznechik 15-byte round trip and ciphertext length"},
        {16, 16, "Kuznechik 16-byte round trip and ciphertext length"},
        {17, 32, "Kuznechik 17-byte round trip and ciphertext length"},
        {31, 32, "Kuznechik 31-byte round trip and ciphertext length"},
        {32, 32, "Kuznechik 32-byte round trip and ciphertext length"},
        {33, 48, "Kuznechik 33-byte round trip and ciphertext length"},
    };
    for (const auto& test : blockCases) {
        const QByteArray plaintext(test.plaintextLength, 'Z');
        const QByteArray ciphertext = crypto.encrypt(plaintext, key);
        verify(test.label, ciphertext.size() == test.ciphertextLength &&
                           crypto.decrypt(ciphertext, key) == plaintext);
    }
#endif

    verify("HEX compact and lowercase", KuznechikEncryption::fromHex(QStringLiteral("aabb")) == QByteArray::fromHex("aabb"));
    verify("HEX spaces and prefixed bytes", KuznechikEncryption::fromHex(QStringLiteral("0xAA 0XBB")) == QByteArray::fromHex("aabb"));
    verify("HEX colon and hyphen separators", KuznechikEncryption::fromHex(QStringLiteral("AA:BB-CC")) == QByteArray::fromHex("aabbcc"));
    verify("HEX invalid letter is rejected", KuznechikEncryption::fromHex(QStringLiteral("AG12")).isEmpty());
    verify("HEX incomplete byte is rejected", KuznechikEncryption::fromHex(QStringLiteral("ABC")).isEmpty());
    verify("HEX encryption rejects a typo", crypto.encryptHex(QStringLiteral("AG12"), key).isEmpty());

    QByteArray message = "012345678901234567890123456789012345678901234567890123456789012";
    std::reverse(message.begin(), message.end()); // RFC 6986 §10.1 presents M1 in this order.
    const auto digest256 = StribogHash::hash256(message);
    const auto digest512 = StribogHash::hash512(message);
    verify("Stribog 256/512 output lengths", digest256.size() == 32 && digest512.size() == 64);
    verify("Stribog deterministic repeat", digest512 == StribogHash::hash512(message));
    verify("Stribog changed message", digest256 != StribogHash::hash256(message + '3'));
    verify("Stribog RFC 6986 M1 byte order, 256", digest256.toHex() == "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d");
    verify("Stribog RFC 6986 M1 byte order, 512", digest512.toHex() == "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b");
    std::cout << "TOTAL " << passed << '/' << attempted << " passed\n";
    return passed == attempted ? 0 : 1;
}
