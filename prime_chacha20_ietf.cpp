#include <gmpxx.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

using Key = std::array<unsigned char, 32>;
using Nonce = std::array<unsigned char, 12>;

constexpr unsigned long EXPONENT = 136279841UL;
constexpr std::size_t TARGET_DIGITS = 40278040;
constexpr std::uint32_t INITIAL_COUNTER = 1;
constexpr Nonce NONCE_DECRYPT{}; // 00...00
constexpr Nonce NONCE_ENCRYPT{0,0,0,0,0,0,0,0,0,0,0,1};

Key derive_key(std::string_view password) {
    Key key{};
    if (!SHA256(reinterpret_cast<const unsigned char*>(password.data()),
                password.size(), key.data()))
        throw std::runtime_error("SHA256 failed");
    return key;
}

// IETF ChaCha20 (RFC 8439) with no counter wrap.
// OpenSSL's raw ChaCha20 accepts the four final state words as a
// 16-byte IV. Encode a little-endian 32-bit counter + 96-bit nonce.
// Its wider internal counter has identical behavior until 2^32 blocks.
void chacha20(std::string& data, const Key& key, const Nonce& nonce,
              std::uint32_t counter = INITIAL_COUNTER) {
    const std::uint64_t blocks = data.size() / 64 + (data.size() % 64 != 0);
    if (blocks > (std::uint64_t{1} << 32) - counter)
        throw std::runtime_error("IETF ChaCha20 counter would overflow");

    std::array<unsigned char, 16> iv{};
    for (unsigned i = 0; i < 4; ++i)
        iv[i] = static_cast<unsigned char>(counter >> (8 * i));
    std::copy(nonce.begin(), nonce.end(), iv.begin() + 4);

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
        ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_chacha20(), nullptr,
                                  key.data(), iv.data()) != 1)
        throw std::runtime_error("ChaCha20 initialization failed");

    constexpr std::size_t CHUNK = 1U << 20;
    for (std::size_t pos = 0; pos < data.size();) {
        int n = static_cast<int>(std::min(CHUNK, data.size() - pos));
        auto* ptr = reinterpret_cast<unsigned char*>(data.data() + pos);
        int written = 0;
        if (EVP_EncryptUpdate(ctx.get(), ptr, &written, ptr, n) != 1
            || written != n)
            throw std::runtime_error("ChaCha20 processing failed");
        pos += static_cast<std::size_t>(n);
    }
    std::array<unsigned char, EVP_MAX_BLOCK_LENGTH> tail{};
    int written = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), tail.data(), &written) != 1 || written)
        throw std::runtime_error("ChaCha20 finalization failed");
}

std::string generate_prime_string(unsigned long exponent) {
    mpz_class prime = 1;
    mpz_mul_2exp(prime.get_mpz_t(), prime.get_mpz_t(), exponent);
    prime -= 1;
    return prime.get_str(10);
}

// Convert raw bytes (including NULs) to zero-padded decimal byte codes.
// Stop at exactly limit digits, even if that cuts the final code.
std::string decimal_codes(std::string_view bytes, std::size_t limit) {
    std::string digits;
    digits.reserve(limit);
    for (unsigned char b : bytes) {
        const char code[] = {
            static_cast<char>('0' + b / 100),
            static_cast<char>('0' + (b / 10) % 10),
            static_cast<char>('0' + b % 10)
        };
        const auto remaining = limit - digits.size();
        digits.append(code, std::min<std::size_t>(3, remaining));
        if (digits.size() == limit)
            break;
    }
    if (digits.size() != limit)
        throw std::runtime_error("Not enough decimal digits");
    return digits;
}

void save_file(const std::string& name, std::string_view data) {
    std::ofstream out(name, std::ios::binary);
    if (!out || !out.write(data.data(), static_cast<std::streamsize>(data.size())))
        throw std::runtime_error("Could not write " + name);
    out.close();
    if (!out)
        throw std::runtime_error("Could not close " + name);
}

void save_hex(const std::string& name, std::string_view data) {
    const char alphabet[] = "0123456789abcdef";
    std::ofstream out(name, std::ios::binary);
    if (!out) throw std::runtime_error("Could not open " + name);
    std::string buffer;
    buffer.reserve(65536);
    for (unsigned char b : data) {
        buffer.push_back(alphabet[b >> 4]);
        buffer.push_back(alphabet[b & 15]);
        if (buffer.size() == 65536) {
            out.write(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            buffer.clear();
        }
    }
    out.write(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    out.close();
    if (!out) throw std::runtime_error("Could not write " + name);
}

void self_test() {
    // RFC 8439 section 2.3.2 block-function known-answer test.
    Key key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<unsigned char>(i);
    const Nonce nonce{0,0,0,9,0,0,0,0x4a,0,0,0,0};
    constexpr unsigned char expected[] = {
        0x10,0xf1,0xe7,0xe4,0xd1,0x3b,0x59,0x15,0x50,0x0f,0xdd,0x1f,0xa3,0x20,0x71,0xc4,
        0xc7,0xd1,0xf4,0xc7,0x33,0xc0,0x68,0x03,0x04,0x22,0xaa,0x9a,0xc3,0xd4,0x6c,0x4e,
        0xd2,0x82,0x64,0x46,0x07,0x9f,0xaa,0x09,0x14,0xc2,0xd7,0x05,0xd9,0x8b,0x02,0xa2,
        0xb5,0x12,0x9c,0xd1,0xde,0x16,0x4e,0xb9,0xcb,0xd0,0x83,0xe8,0xa2,0x50,0x3c,0x4e
    };
    std::string block(64, '\0');
    chacha20(block, key, nonce);
    if (!std::equal(block.begin(), block.end(), std::begin(expected),
                    [](unsigned char a, unsigned char b) { return a == b; }))
        throw std::runtime_error("RFC 8439 test vector failed");
    chacha20(block, key, nonce);
    if (block != std::string(64, '\0'))
        throw std::runtime_error("Round-trip failed");
    if (generate_prime_string(13) != "8191"
        || decimal_codes(std::string("\0A\xff", 3), 8) != "00006525")
        throw std::runtime_error("GMP or decimal encoding test failed");

    // Small end-to-end pipeline.
    std::string input = generate_prime_string(13) + "105105";
    const auto test_key = derive_key("joseph");
    chacha20(input, test_key, NONCE_DECRYPT);
    const std::string digits = decimal_codes(input, 20);
    std::string ciphertext = digits;
    chacha20(ciphertext, test_key, NONCE_ENCRYPT);
    chacha20(ciphertext, test_key, NONCE_ENCRYPT);
    if (ciphertext != digits || digits.size() != 20)
        throw std::runtime_error("Pipeline test failed");
}

int main(int argc, char** argv) {
    try {
        self_test();
        if (argc == 2 && std::string_view(argv[1]) == "--test") {
            std::cout << "All self-tests passed.\n";
            return 0;
        }
        if (argc != 1) {
            std::cerr << "Usage: " << argv[0] << " [--test]\n";
            return 1;
        }

        const Key key = derive_key("joseph");

        // 1. Generate 2^136279841 - 1 with GMP.
        std::cout << "Generating Mersenne prime..." << std::endl;
        std::string prime = generate_prime_string(EXPONENT);
        std::cout << "Prime digits: " << prime.size() << '\n';

        // 2. Append the literal suffix.
        prime += "105105";

        // 3. Decrypt the decimal ASCII bytes using IETF ChaCha20.
        // Encryption and decryption are the same XOR operation.
        std::cout << "Decrypting..." << std::endl;
        chacha20(prime, key, NONCE_DECRYPT);

        // 4-5. Encode bytes as decimal numbers and truncate.
        std::string digits = decimal_codes(prime, TARGET_DIGITS);
        save_file("truncated_digits.txt", digits);
        std::cout << "Truncated digits: " << digits.size() << '\n';

        // 6. Encrypt the decimal ASCII string with the same key
        // but a different nonce.
        std::cout << "Encrypting..." << std::endl;
        chacha20(digits, key, NONCE_ENCRYPT);
        save_file("final_encrypted.bin", digits);
        save_hex("final_encrypted.hex", digits);

        std::cout << "Binary ciphertext bytes: " << digits.size() << '\n'
                  << "Hex ciphertext characters: " << digits.size() * 2 << '\n'
                  << "Done.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}
