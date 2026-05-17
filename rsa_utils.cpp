#include "rsa_utils.h"

#include <array>
#include <chrono>
#include <random>
#include <stdexcept>

namespace {

using u64 = uint64_t;
using u128 = __uint128_t;

u64 MulMod(u64 a, u64 b, u64 mod) {
    return static_cast<u64>((static_cast<u128>(a) * b) % mod);
}

u64 PowMod(u64 base, u64 exp, u64 mod) {
    u64 result = 1 % mod;
    u64 a = base % mod;
    while (exp > 0) {
        if (exp & 1) {
            result = MulMod(result, a, mod);
        }
        a = MulMod(a, a, mod);
        exp >>= 1;
    }
    return result;
}

u64 Gcd(u64 a, u64 b) {
    while (b != 0) {
        u64 t = a % b;
        a = b;
        b = t;
    }
    return a;
}

int64_t Egcd(int64_t a, int64_t b, int64_t* x, int64_t* y) {
    if (b == 0) {
        *x = 1;
        *y = 0;
        return a;
    }
    int64_t x1 = 0;
    int64_t y1 = 0;
    int64_t g = Egcd(b, a % b, &x1, &y1);
    *x = y1;
    *y = x1 - (a / b) * y1;
    return g;
}

u64 ModInv(u64 a, u64 mod) {
    int64_t x = 0;
    int64_t y = 0;
    int64_t g = Egcd(static_cast<int64_t>(a), static_cast<int64_t>(mod), &x, &y);
    if (g != 1) {
        return 0;
    }
    int64_t res = x % static_cast<int64_t>(mod);
    if (res < 0) {
        res += static_cast<int64_t>(mod);
    }
    return static_cast<u64>(res);
}

bool IsPrime(u64 n) {
    if (n < 2) {
        return false;
    }
    for (u64 p : {2ULL, 3ULL, 5ULL, 7ULL, 11ULL, 13ULL, 17ULL, 19ULL, 23ULL, 29ULL, 31ULL, 37ULL}) {
        if (n % p == 0) {
            return n == p;
        }
    }

    u64 d = n - 1;
    int s = 0;
    while ((d & 1) == 0) {
        d >>= 1;
        ++s;
    }

    auto witness = [&](u64 a) {
        u64 x = PowMod(a, d, n);
        if (x == 1 || x == n - 1) {
            return false;
        }
        for (int i = 1; i < s; ++i) {
            x = MulMod(x, x, n);
            if (x == n - 1) {
                return false;
            }
        }
        return true;
    };

    for (u64 a : {2ULL, 3ULL, 5ULL, 7ULL, 11ULL, 13ULL, 17ULL, 19ULL, 23ULL, 29ULL, 31ULL, 37ULL}) {
        if (a >= n) {
            continue;
        }
        if (witness(a)) {
            return false;
        }
    }
    return true;
}

u64 RandomBits(int bits, std::mt19937_64& rng) {
    if (bits <= 1 || bits > 63) {
        throw std::runtime_error("invalid prime size");
    }
    u64 mask = (bits == 64) ? ~0ULL : ((1ULL << bits) - 1ULL);
    u64 v = rng() & mask;
    v |= (1ULL << (bits - 1));
    v |= 1ULL;
    return v;
}

u64 RandomPrime(int bits, std::mt19937_64& rng) {
    while (true) {
        u64 cand = RandomBits(bits, rng);
        if (IsPrime(cand)) {
            return cand;
        }
    }
}

bool ValidateKey(u64 n, u64 e, u64 d) {
    for (u64 m = 0; m <= 255; ++m) {
        if (m >= n) {
            return false;
        }
        u64 c = PowMod(m, e, n);
        u64 dec = PowMod(c, d, n);
        if (dec != m) {
            return false;
        }
    }
    return true;
}

}  // namespace

RsaKeyPair RsaCipher::GenerateKeyPair(int bits) {
    if (bits < 16 || bits > 62) {
        throw std::runtime_error("RSA bits out of range");
    }

    std::random_device rd;
    u64 seed = static_cast<u64>(rd()) ^
               static_cast<u64>(std::chrono::high_resolution_clock::now().time_since_epoch().count());
    std::mt19937_64 rng(seed);

    while (true) {
        int half = bits / 2;
        u64 p = RandomPrime(half, rng);
        u64 q = RandomPrime(bits - half, rng);
        while (q == p) {
            q = RandomPrime(bits - half, rng);
        }

        u64 n = p * q;
        u64 phi = (p - 1) * (q - 1);

        u64 e = 65537;
        if (Gcd(e, phi) != 1) {
            e = 3;
            while (e < phi && Gcd(e, phi) != 1) {
                e += 2;
            }
        }

        u64 d = ModInv(e, phi);
        if (d == 0) {
            continue;
        }

        if (!ValidateKey(n, e, d)) {
            continue;
        }

        RsaKeyPair pair{};
        pair.public_key = {n, e};
        pair.private_key = {n, d};
        pair.p = p;
        pair.q = q;
        pair.phi = phi;
        return pair;
    }
}

uint64_t RsaCipher::Encrypt(uint64_t m, const RsaPublicKey& key) {
    if (m >= key.n) {
        throw std::runtime_error("RSA plaintext too large");
    }
    return PowMod(m, key.e, key.n);
}

uint64_t RsaCipher::Decrypt(uint64_t c, const RsaPrivateKey& key) {
    if (c >= key.n) {
        throw std::runtime_error("RSA ciphertext too large");
    }
    return PowMod(c, key.d, key.n);
}
