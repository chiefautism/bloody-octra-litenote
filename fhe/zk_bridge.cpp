// Real Octra BN254 Groth16 ZK verifier C++17 FFI bridge for Blood (octra_fhe).
// Exact 1:1 port of lite_node_mainnet/zk_ffi/zk_stubs.cpp using portable Herumi mcl.

#include <mcl/bn.h>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace {

constexpr size_t G1_SIZE = 64;
constexpr size_t G2_SIZE = 128;
constexpr size_t FE_SIZE = 32;
constexpr size_t MAGIC_SIZE = 6;
constexpr size_t VK_HEADER_SIZE = MAGIC_SIZE + 4;
constexpr size_t VK_FIXED_SIZE = VK_HEADER_SIZE + G1_SIZE + 3 * G2_SIZE;
constexpr size_t PROOF_SIZE = MAGIC_SIZE + G1_SIZE + G2_SIZE + G1_SIZE;
constexpr uint32_t MAX_N_PUBLIC = 32;
constexpr size_t SCRATCH_SIZE = 128;

constexpr int IO_BE = MCLBN_IO_SERIALIZE | MCLBN_IO_BIG_ENDIAN;

bool check_field() {
    char order[128] = {0};
    mclBn_getCurveOrder(order, sizeof(order));
    if (std::strcmp(order, "21888242871839275222246405745257275088548364400416034343698204186575808495617") != 0)
        return false;
    std::memset(order, 0, sizeof(order));
    mclBn_getFieldOrder(order, sizeof(order));
    if (std::strcmp(order, "21888242871839275222246405745257275088696311157297823662689037894645226208583") != 0)
        return false;
    mclBnFp left, right, product, expected;
    mclBnFp_setInt32(&left, 2);
    mclBnFp_setInt32(&right, 3);
    mclBnFp_setInt32(&expected, 6);
    mclBnFp_mul(&product, &left, &right);
    return mclBnFp_isEqual(&product, &expected) != 0;
}

bool ensure_init() {
    static const bool init_ok = [] {
        int ret = mclBn_init(MCL_BN_SNARK1, MCLBN_COMPILED_TIME_VAR);
        if (ret == 0) {
            mclBn_verifyOrderG1(1);
            mclBn_verifyOrderG2(1);
            return check_field();
        }
        return false;
    }();
    return init_ok;
}

bool is_all_zero(const uint8_t* buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (buf[i]) return false;
    }
    return true;
}

bool round_trip_exact(const char* back, size_t n, const uint8_t* buf) {
    if (n < FE_SIZE) return false;
    size_t excess = n - FE_SIZE;
    for (size_t i = 0; i < excess; i++) {
        if (back[i] != 0) return false;
    }
    return std::memcmp(back + excess, buf, FE_SIZE) == 0;
}

bool fp_deserialize_strict(mclBnFp* x, const uint8_t* buf) {
    if (mclBnFp_setStr(x, reinterpret_cast<const char*>(buf), FE_SIZE, IO_BE) != 0) return false;
    char back[SCRATCH_SIZE];
    size_t n = mclBnFp_getStr(back, sizeof(back), x, IO_BE);
    if (n == 0) return false;
    return round_trip_exact(back, n, buf);
}

bool fp2_deserialize(mclBnFp2* x, const uint8_t* buf) {
    return fp_deserialize_strict(&x->d[0], buf)
        && fp_deserialize_strict(&x->d[1], buf + FE_SIZE);
}

bool g1_deserialize(mclBnG1* P, const uint8_t* buf) {
    if (is_all_zero(buf, G1_SIZE)) return false;
    if (!fp_deserialize_strict(&P->x, buf)) return false;
    if (!fp_deserialize_strict(&P->y, buf + FE_SIZE)) return false;
    mclBnFp_setInt32(&P->z, 1);
    return mclBnG1_isValid(P) != 0;
}

bool g2_deserialize(mclBnG2* P, const uint8_t* buf) {
    if (is_all_zero(buf, G2_SIZE)) return false;
    if (!fp2_deserialize(&P->x, buf)) return false;
    if (!fp2_deserialize(&P->y, buf + 2 * FE_SIZE)) return false;
    mclBnFp_setInt32(&P->z.d[0], 1);
    mclBnFp_clear(&P->z.d[1]);
    return mclBnG2_isValid(P) != 0;
}

bool fr_deserialize_strict(mclBnFr* x, const uint8_t* buf) {
    if (mclBnFr_setBigEndianMod(x, buf, FE_SIZE) != 0) return false;
    char back[SCRATCH_SIZE];
    size_t n = mclBnFr_getStr(back, sizeof(back), x, IO_BE);
    if (n == 0) return false;
    return round_trip_exact(back, n, buf);
}

bool fp_serialize_be(uint8_t* out, const mclBnFp* x) {
    char tmp[SCRATCH_SIZE];
    size_t n = mclBnFp_getStr(tmp, sizeof(tmp), x, IO_BE);
    if (n == 0 || n > FE_SIZE) return false;
    std::memset(out, 0, FE_SIZE);
    std::memcpy(out + (FE_SIZE - n), tmp, n);
    return true;
}

bool fr_serialize_be(uint8_t* out, const mclBnFr* x) {
    char tmp[SCRATCH_SIZE];
    size_t n = mclBnFr_getStr(tmp, sizeof(tmp), x, IO_BE);
    if (n == 0 || n > FE_SIZE) return false;
    std::memset(out, 0, FE_SIZE);
    std::memcpy(out + (FE_SIZE - n), tmp, n);
    return true;
}

bool g1_serialize_be(uint8_t* out, const mclBnG1* P) {
    mclBnG1 norm;
    mclBnG1_normalize(&norm, P);
    return fp_serialize_be(out, &norm.x) && fp_serialize_be(out + FE_SIZE, &norm.y);
}

bool g2_serialize_be(uint8_t* out, const mclBnG2* P) {
    mclBnG2 norm;
    mclBnG2_normalize(&norm, P);
    return fp_serialize_be(out, &norm.x.d[0])
        && fp_serialize_be(out + FE_SIZE, &norm.x.d[1])
        && fp_serialize_be(out + 2 * FE_SIZE, &norm.y.d[0])
        && fp_serialize_be(out + 3 * FE_SIZE, &norm.y.d[1]);
}

struct ParsedVK {
    uint32_t n_public;
    const uint8_t* alpha;
    const uint8_t* beta;
    const uint8_t* gamma;
    const uint8_t* delta;
    const uint8_t* ic;
    size_t ic_count;
};

struct ParsedProof {
    const uint8_t* a;
    const uint8_t* b;
    const uint8_t* c;
};

bool parse_vk(const uint8_t* buf, size_t len, ParsedVK& out) {
    if (!buf || len < VK_FIXED_SIZE) return false;
    if (std::memcmp(buf, "OG16V1", MAGIC_SIZE) != 0) return false;
    uint32_t n =
        (static_cast<uint32_t>(buf[MAGIC_SIZE]) << 24) |
        (static_cast<uint32_t>(buf[MAGIC_SIZE + 1]) << 16) |
        (static_cast<uint32_t>(buf[MAGIC_SIZE + 2]) << 8) |
        static_cast<uint32_t>(buf[MAGIC_SIZE + 3]);
    if (n > MAX_N_PUBLIC) return false;
    size_t expected = VK_FIXED_SIZE + static_cast<size_t>(n + 1) * G1_SIZE;
    if (len != expected) return false;
    out.n_public = n;
    out.alpha = buf + VK_HEADER_SIZE;
    out.beta = out.alpha + G1_SIZE;
    out.gamma = out.beta + G2_SIZE;
    out.delta = out.gamma + G2_SIZE;
    out.ic = out.delta + G2_SIZE;
    out.ic_count = static_cast<size_t>(n) + 1;
    return true;
}

bool parse_proof(const uint8_t* buf, size_t len, ParsedProof& out) {
    if (!buf || len != PROOF_SIZE) return false;
    if (std::memcmp(buf, "OG16P1", MAGIC_SIZE) != 0) return false;
    out.a = buf + MAGIC_SIZE;
    out.b = out.a + G1_SIZE;
    out.c = out.b + G2_SIZE;
    return true;
}

bool parse_inputs_shape(size_t len, uint32_t expected_n) {
    if (len % FE_SIZE != 0) return false;
    return static_cast<uint32_t>(len / FE_SIZE) == expected_n;
}

bool groth16_verify_bn254_impl(
    const uint8_t* vk_bytes, size_t vk_len,
    const uint8_t* proof_bytes, size_t proof_len,
    const uint8_t* inputs_bytes, size_t inputs_len) {

    ParsedVK vk;
    if (!parse_vk(vk_bytes, vk_len, vk)) return false;
    ParsedProof pf;
    if (!parse_proof(proof_bytes, proof_len, pf)) return false;
    if (!parse_inputs_shape(inputs_len, vk.n_public)) return false;
    if (vk.n_public > 0 && !inputs_bytes) return false;

    mclBnG1 alpha;
    mclBnG2 beta, gamma, delta;
    if (!g1_deserialize(&alpha, vk.alpha)) return false;
    if (!g2_deserialize(&beta, vk.beta)) return false;
    if (!g2_deserialize(&gamma, vk.gamma)) return false;
    if (!g2_deserialize(&delta, vk.delta)) return false;

    mclBnG1 a, c;
    mclBnG2 b;
    if (!g1_deserialize(&a, pf.a)) return false;
    if (!g2_deserialize(&b, pf.b)) return false;
    if (!g1_deserialize(&c, pf.c)) return false;

    mclBnG1 L;
    if (!g1_deserialize(&L, vk.ic)) return false;
    for (uint32_t i = 0; i < vk.n_public; i++) {
        mclBnFr scalar;
        if (!fr_deserialize_strict(&scalar, inputs_bytes + static_cast<size_t>(i) * FE_SIZE)) return false;
        mclBnG1 ic_i;
        if (!g1_deserialize(&ic_i, vk.ic + static_cast<size_t>(i + 1) * G1_SIZE)) return false;
        mclBnG1 term;
        mclBnG1_mul(&term, &ic_i, &scalar);
        mclBnG1_add(&L, &L, &term);
    }

    mclBnG1 neg_a;
    mclBnG1_neg(&neg_a, &a);

    mclBnG1 g1s[4];
    mclBnG2 g2s[4];
    std::memcpy(&g1s[0], &neg_a, sizeof(mclBnG1));
    std::memcpy(&g1s[1], &alpha, sizeof(mclBnG1));
    std::memcpy(&g1s[2], &L, sizeof(mclBnG1));
    std::memcpy(&g1s[3], &c, sizeof(mclBnG1));
    std::memcpy(&g2s[0], &b, sizeof(mclBnG2));
    std::memcpy(&g2s[1], &beta, sizeof(mclBnG2));
    std::memcpy(&g2s[2], &gamma, sizeof(mclBnG2));
    std::memcpy(&g2s[3], &delta, sizeof(mclBnG2));

    mclBnGT result;
    mclBn_millerLoopVec(&result, g1s, g2s, 4);
    mclBn_finalExp(&result, &result);

    return mclBnGT_isOne(&result) != 0;
}

} // namespace

extern "C" {

int32_t octra_zk_init() {
    return ensure_init() ? 1 : 0;
}

int32_t octra_zk_groth16_verify_bn254(
    const uint8_t* vk_ptr, size_t vk_len,
    const uint8_t* proof_ptr, size_t proof_len,
    const uint8_t* inputs_ptr, size_t inputs_len
) {
    if (!ensure_init()) return -1;
    bool ok = groth16_verify_bn254_impl(vk_ptr, vk_len, proof_ptr, proof_len, inputs_ptr, inputs_len);
    return ok ? 1 : 0;
}

int32_t octra_zk_make_valid_groth16_bn254(
    uint32_t n_public,
    uint8_t* vk_out, size_t vk_cap,
    uint8_t* proof_out, size_t proof_cap,
    uint8_t* inputs_out, size_t inputs_cap
) {
    if (!ensure_init()) return -1;
    if (n_public > MAX_N_PUBLIC) return -2;
    size_t vk_len = VK_FIXED_SIZE + static_cast<size_t>(n_public + 1) * G1_SIZE;
    size_t in_len = static_cast<size_t>(n_public) * FE_SIZE;
    if (!vk_out || vk_cap < vk_len || !proof_out || proof_cap < PROOF_SIZE) return -3;
    if (n_public > 0 && (!inputs_out || inputs_cap < in_len)) return -4;

    mclBnG1 g1;
    mclBnG2 g2;
    if (mclBnG1_hashAndMapTo(&g1, "octra:test:g1", 13) != 0) return -5;
    if (mclBnG2_hashAndMapTo(&g2, "octra:test:g2", 13) != 0) return -6;

    mclBnFr alpha_s, beta_s, gamma_s, delta_s, a_s, b_s;
    mclBnFr_setInt32(&alpha_s, 7);
    mclBnFr_setInt32(&beta_s, 11);
    mclBnFr_setInt32(&gamma_s, 13);
    mclBnFr_setInt32(&delta_s, 17);
    mclBnFr_setInt32(&a_s, 19);
    mclBnFr_setInt32(&b_s, 23);

    // Serialize VK header
    std::memcpy(vk_out, "OG16V1", MAGIC_SIZE);
    vk_out[MAGIC_SIZE] = static_cast<uint8_t>((n_public >> 24) & 0xFF);
    vk_out[MAGIC_SIZE + 1] = static_cast<uint8_t>((n_public >> 16) & 0xFF);
    vk_out[MAGIC_SIZE + 2] = static_cast<uint8_t>((n_public >> 8) & 0xFF);
    vk_out[MAGIC_SIZE + 3] = static_cast<uint8_t>(n_public & 0xFF);

    mclBnG1 alpha_pt;
    mclBnG2 beta_pt, gamma_pt, delta_pt;
    mclBnG1_mul(&alpha_pt, &g1, &alpha_s);
    mclBnG2_mul(&beta_pt, &g2, &beta_s);
    mclBnG2_mul(&gamma_pt, &g2, &gamma_s);
    mclBnG2_mul(&delta_pt, &g2, &delta_s);

    uint8_t* p = vk_out + VK_HEADER_SIZE;
    if (!g1_serialize_be(p, &alpha_pt)) return -7;
    p += G1_SIZE;
    if (!g2_serialize_be(p, &beta_pt)) return -8;
    p += G2_SIZE;
    if (!g2_serialize_be(p, &gamma_pt)) return -9;
    p += G2_SIZE;
    if (!g2_serialize_be(p, &delta_pt)) return -10;
    p += G2_SIZE;

    // IC_0 and IC_1..IC_n + public inputs
    mclBnFr ic0_s, l_s;
    mclBnFr_setInt32(&ic0_s, 31);
    l_s = ic0_s;
    mclBnG1 ic0_pt;
    mclBnG1_mul(&ic0_pt, &g1, &ic0_s);
    if (!g1_serialize_be(p, &ic0_pt)) return -11;
    p += G1_SIZE;

    for (uint32_t i = 0; i < n_public; i++) {
        mclBnFr ic_s, x_s, prod;
        mclBnFr_setInt32(&ic_s, static_cast<int32_t>(33 + 2 * i));
        mclBnFr_setInt32(&x_s, static_cast<int32_t>(100 + i));
        mclBnG1 ic_pt;
        mclBnG1_mul(&ic_pt, &g1, &ic_s);
        if (!g1_serialize_be(p, &ic_pt)) return -12;
        p += G1_SIZE;
        if (!fr_serialize_be(inputs_out + static_cast<size_t>(i) * FE_SIZE, &x_s)) return -13;
        mclBnFr_mul(&prod, &ic_s, &x_s);
        mclBnFr_add(&l_s, &l_s, &prod);
    }

    // Solve c_s = (a_s * b_s - alpha_s * beta_s - l_s * gamma_s) / delta_s
    mclBnFr lhs, ab_term, lg_term, num, inv_delta, c_s;
    mclBnFr_mul(&lhs, &a_s, &b_s);
    mclBnFr_mul(&ab_term, &alpha_s, &beta_s);
    mclBnFr_mul(&lg_term, &l_s, &gamma_s);
    mclBnFr_sub(&num, &lhs, &ab_term);
    mclBnFr_sub(&num, &num, &lg_term);
    mclBnFr_inv(&inv_delta, &delta_s);
    mclBnFr_mul(&c_s, &num, &inv_delta);

    mclBnG1 a_pt, c_pt;
    mclBnG2 b_pt;
    mclBnG1_mul(&a_pt, &g1, &a_s);
    mclBnG2_mul(&b_pt, &g2, &b_s);
    mclBnG1_mul(&c_pt, &g1, &c_s);

    std::memcpy(proof_out, "OG16P1", MAGIC_SIZE);
    if (!g1_serialize_be(proof_out + MAGIC_SIZE, &a_pt)) return -14;
    if (!g2_serialize_be(proof_out + MAGIC_SIZE + G1_SIZE, &b_pt)) return -15;
    if (!g1_serialize_be(proof_out + MAGIC_SIZE + G1_SIZE + G2_SIZE, &c_pt)) return -16;

    return 1;
}

} // extern "C"
