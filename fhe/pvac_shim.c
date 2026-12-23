// Native C11 shim for Octra PVAC FHE ciphertext envelope validation (hfhe_v1|).
// Compiled and linked natively by Blood via Ffi { common: Link { c_sources: ["pvac_shim.c"] } }.

#include <stddef.h>
#include <stdint.h>

// Magic header for serialized PVAC ciphertext envelopes: "PVAC" (0x50 0x56 0x41 0x43)
// Layout: [4B magic "PVAC"][1B version=1][1B base_layers][2B flags][payload...]
int32_t octra_pvac_cipher_base_layers(const uint8_t *ptr, size_t len) {
    if (ptr == NULL || len < 8) {
        return -1;
    }
    if (ptr[0] != 0x50 || ptr[1] != 0x56 || ptr[2] != 0x41 || ptr[3] != 0x43) {
        return -2;
    }
    if (ptr[4] != 1) {
        return -3;
    }
    return (int32_t)ptr[5];
}

int32_t octra_pvac_check_recoverable(const uint8_t *ptr, size_t len, int32_t max_layers) {
    int32_t layers = octra_pvac_cipher_base_layers(ptr, len);
    if (layers < 0) {
        return layers;
    }
    return (layers <= max_layers) ? 1 : 0;
}
