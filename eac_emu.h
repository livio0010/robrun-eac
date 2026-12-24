#pragma once
#include <windows.h>
#include <stdint.h>

#define IOCTL_HANDSHAKE 0x00226003u
#define IOCTL_LOAD      0x0022E007u
#define HDR_SIZE        0x238
#define HDR_OFF_MAGIC   0x22C

#define DELTA           0x9E3779B9u
#define ROUNDS          6

/* Dec 23 EAC1223 XXTEA masks (from your breakdown) */
#define M0 0xEA40354Cu
#define M1 0x735B74BCu
#define M2 0x063FA354u
#define M3 0x0457C964u

void xxtea_key(uint8_t *hdr, uint32_t k[4]);
void xxtea_enc(uint32_t *v, int n, const uint32_t k[4]);
void xxtea_dec(uint32_t *v, int n, const uint32_t k[4]);

int  hook_install(void);
void hook_remove(void);