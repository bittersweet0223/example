#ifndef RSA_UTILS_H
#define RSA_UTILS_H

#include <cstdint>

struct RsaPublicKey {
    uint64_t n;
    uint64_t e;
};

struct RsaPrivateKey {
    uint64_t n;
    uint64_t d;
};

struct RsaKeyPair {
    RsaPublicKey public_key;
    RsaPrivateKey private_key;
    uint64_t p;
    uint64_t q;
    uint64_t phi;
};

class RsaCipher {
public:
    static RsaKeyPair GenerateKeyPair(int bits);
    static uint64_t Encrypt(uint64_t m, const RsaPublicKey& key);
    static uint64_t Decrypt(uint64_t c, const RsaPrivateKey& key);
};

#endif
