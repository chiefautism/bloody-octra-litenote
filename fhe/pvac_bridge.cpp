// Real Octra PVAC FHE C++17 FFI bridge for Blood (octra_fhe).
// Wraps vendor/pvac/pvac_c_api.h with flat slice C-ABI functions matching Blood's [u8] / mut [u8] layout.

#include "vendor/pvac/pvac_c_api.h"
#include <cstring>
#include <cstdint>
#include <cstddef>
#include <mutex>
#include <vector>

namespace {
struct CachedKeyEntry {
    uint8_t seed[32] = {};
    pvac_pubkey pk = nullptr;
    pvac_seckey sk = nullptr;
};

struct CachedKey {
    static constexpr size_t MAX_ENTRIES = 16;
    std::mutex mu;
    pvac_params prm = nullptr;
    std::vector<CachedKeyEntry> entries;

    void get(const uint8_t s[32], pvac_pubkey *pk_out, pvac_seckey *sk_out) {
        if (!prm) {
            prm = pvac_default_params();
        }
        for (const auto &e : entries) {
            if (std::memcmp(e.seed, s, 32) == 0) {
                *pk_out = e.pk;
                *sk_out = e.sk;
                return;
            }
        }
        if (entries.size() >= MAX_ENTRIES) {
            pvac_free_pubkey(entries.front().pk);
            pvac_free_seckey(entries.front().sk);
            entries.erase(entries.begin());
        }
        CachedKeyEntry fresh;
        std::memcpy(fresh.seed, s, 32);
        pvac_keygen_from_seed(prm, s, &fresh.pk, &fresh.sk);
        entries.push_back(fresh);
        *pk_out = fresh.pk;
        *sk_out = fresh.sk;
    }
};

CachedKey &key_cache() {
    static CachedKey c;
    return c;
}
} // namespace

extern "C" {

int32_t octra_pvac_cipher_base_layers(const uint8_t *ptr, size_t len) {
    if (ptr == nullptr || len < 8) {
        return -1;
    }
    if (ptr[0] != 0x50 || ptr[1] != 0x56 || ptr[2] != 0x41 || ptr[3] != 0x43) {
        return -2;
    }
    if (ptr[4] != 1) {
        return -3;
    }
    return static_cast<int32_t>(ptr[5]);
}

int32_t octra_pvac_check_recoverable(const uint8_t *ptr, size_t len, int32_t max_layers) {
    int32_t layers = octra_pvac_cipher_base_layers(ptr, len);
    if (layers < 0) {
        return layers;
    }
    return (layers <= max_layers) ? 1 : 0;
}

int32_t octra_pvac_aes_kat(uint8_t *out, size_t len) {
    if (out == nullptr || len < 16) {
        return -1;
    }
    pvac_aes_kat(out);
    return 16;
}

int64_t octra_pvac_encrypt_u64(
    const uint8_t *seed_ptr, size_t seed_len,
    uint64_t value,
    const uint8_t *enc_seed_ptr, size_t enc_seed_len,
    uint8_t *out_ptr, size_t out_cap
) {
    if (!seed_ptr || seed_len != 32 || !enc_seed_ptr || enc_seed_len != 32 || !out_ptr) {
        return -1;
    }
    auto &cache = key_cache();
    std::lock_guard<std::mutex> lock(cache.mu);
    pvac_pubkey pk = nullptr;
    pvac_seckey sk = nullptr;
    cache.get(seed_ptr, &pk, &sk);
    pvac_cipher ct = pvac_enc_value_seeded(pk, sk, value, enc_seed_ptr);
    size_t ct_len = 0;
    uint8_t *ser = pvac_serialize_cipher(ct, &ct_len);
    int64_t ret = -2;
    if (ser && ct_len <= out_cap) {
        std::memcpy(out_ptr, ser, ct_len);
        ret = static_cast<int64_t>(ct_len);
    }
    if (ser) pvac_free_bytes(ser);
    pvac_free_cipher(ct);
    return ret;
}

int64_t octra_pvac_decrypt_u64(
    const uint8_t *seed_ptr, size_t seed_len,
    const uint8_t *ct_ptr, size_t ct_len
) {
    if (!seed_ptr || seed_len != 32 || !ct_ptr || ct_len == 0) {
        return -1;
    }
    auto &cache = key_cache();
    std::lock_guard<std::mutex> lock(cache.mu);
    pvac_pubkey pk = nullptr;
    pvac_seckey sk = nullptr;
    cache.get(seed_ptr, &pk, &sk);
    pvac_cipher ct = pvac_deserialize_cipher(ct_ptr, ct_len);
    int64_t out_val = -2;
    if (ct) {
        uint64_t v = pvac_dec_value(pk, sk, ct);
        out_val = static_cast<int64_t>(v);
        pvac_free_cipher(ct);
    }
    return out_val;
}

int64_t octra_pvac_add_ciphers(
    const uint8_t *seed_ptr, size_t seed_len,
    const uint8_t *a_ptr, size_t a_len,
    const uint8_t *b_ptr, size_t b_len,
    uint8_t *out_ptr, size_t out_cap
) {
    if (!seed_ptr || seed_len != 32 || !a_ptr || !b_ptr || !out_ptr) {
        return -1;
    }
    auto &cache = key_cache();
    std::lock_guard<std::mutex> lock(cache.mu);
    pvac_pubkey pk = nullptr;
    pvac_seckey sk = nullptr;
    cache.get(seed_ptr, &pk, &sk);
    pvac_cipher ca = pvac_deserialize_cipher(a_ptr, a_len);
    pvac_cipher cb = pvac_deserialize_cipher(b_ptr, b_len);
    int64_t ret = -2;
    if (ca && cb) {
        pvac_cipher sum = pvac_ct_add(pk, ca, cb);
        size_t slen = 0;
        uint8_t *ser = pvac_serialize_cipher(sum, &slen);
        if (ser && slen <= out_cap) {
            std::memcpy(out_ptr, ser, slen);
            ret = static_cast<int64_t>(slen);
        }
        if (ser) pvac_free_bytes(ser);
        pvac_free_cipher(sum);
    }
    if (ca) pvac_free_cipher(ca);
    if (cb) pvac_free_cipher(cb);
    return ret;
}

int64_t octra_pvac_sub_ciphers(
    const uint8_t *seed_ptr, size_t seed_len,
    const uint8_t *a_ptr, size_t a_len,
    const uint8_t *b_ptr, size_t b_len,
    uint8_t *out_ptr, size_t out_cap
) {
    if (!seed_ptr || seed_len != 32 || !a_ptr || !b_ptr || !out_ptr) {
        return -1;
    }
    auto &cache = key_cache();
    std::lock_guard<std::mutex> lock(cache.mu);
    pvac_pubkey pk = nullptr;
    pvac_seckey sk = nullptr;
    cache.get(seed_ptr, &pk, &sk);
    pvac_cipher ca = pvac_deserialize_cipher(a_ptr, a_len);
    pvac_cipher cb = pvac_deserialize_cipher(b_ptr, b_len);
    int64_t ret = -2;
    if (ca && cb) {
        pvac_cipher diff = pvac_ct_sub(pk, ca, cb);
        size_t slen = 0;
        uint8_t *ser = pvac_serialize_cipher(diff, &slen);
        if (ser && slen <= out_cap) {
            std::memcpy(out_ptr, ser, slen);
            ret = static_cast<int64_t>(slen);
        }
        if (ser) pvac_free_bytes(ser);
        pvac_free_cipher(diff);
    }
    if (ca) pvac_free_cipher(ca);
    if (cb) pvac_free_cipher(cb);
    return ret;
}

int32_t octra_pvac_verify_zero_roundtrip(
    const uint8_t *seed_ptr, size_t seed_len,
    const uint8_t *enc_seed_ptr, size_t enc_seed_len
) {
    if (!seed_ptr || seed_len != 32 || !enc_seed_ptr || enc_seed_len != 32) {
        return -1;
    }
    auto &cache = key_cache();
    std::lock_guard<std::mutex> lock(cache.mu);
    pvac_pubkey pk = nullptr;
    pvac_seckey sk = nullptr;
    cache.get(seed_ptr, &pk, &sk);
    pvac_cipher z = pvac_enc_zero_seeded(pk, sk, enc_seed_ptr);
    pvac_zero_proof zp = pvac_make_zero_proof(pk, sk, z);
    int ok = pvac_verify_zero(pk, z, zp);
    pvac_free_zero_proof(zp);
    pvac_free_cipher(z);
    return ok ? 1 : 0;
}

} // extern "C"
