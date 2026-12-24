#include "eac_emu.h"

void xxtea_key(uint8_t *hdr, uint32_t k[4])
{
    uintptr_t p = (uintptr_t)hdr;
    k[0] = (uint32_t)p ^ M0;
    k[1] = (uint32_t)(p >> 32) ^ M1;
    k[2] = GetCurrentProcessId() ^ M2;
    k[3] = M3;
}

void xxtea_enc(uint32_t *v, int n, const uint32_t k[4])
{
    uint32_t sum = 0;
    for (int r = 0; r < ROUNDS; r++) {
        sum += DELTA;
        for (int i = 0; i < n; i++) {
            uint32_t y = v[(i + 1) % n];
            uint32_t z = v[(i + n - 1) % n];
            v[i] += (((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4))
                     ^ ((sum ^ y) + (k[(i & 3) ^ 1] ^ z)));
        }
    }
}

void xxtea_dec(uint32_t *v, int n, const uint32_t k[4])
{
    uint32_t sum = DELTA * ROUNDS;
    for (int r = 0; r < ROUNDS; r++) {
        for (int i = n; i-- > 0;) {
            uint32_t y = v[(i + 1) % n];
            uint32_t z = v[(i + n - 1) % n];
            v[i] -= (((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4))
                     ^ ((sum ^ y) + (k[(i & 3) ^ 1] ^ z)));
        }
        sum -= DELTA;
    }
}