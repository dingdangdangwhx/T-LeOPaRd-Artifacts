#ifndef NIZK2_COMMITMENT_H
#define NIZK2_COMMITMENT_H

/* The q64 proof binds the aggregate key using this small-modulus commitment. */
#define NIZK2_COM_Q 4194301LL
#define NIZK2_COM_RANK 16
#if LEOPARD_LOGQ == 64
#define NIZK2_COM_ALPHABET 199
#else
#define NIZK2_COM_ALPHABET 187
#endif
#define NIZK2_COM_SCALE (NIZK2_COM_Q / NIZK2_COM_ALPHABET)
#define NIZK2_COM_BITS 22
#define NIZK2_COM_VERSION 1
#ifndef NIZK2_SMALL_COMMITMENT
#define NIZK2_SMALL_COMMITMENT 0
#endif
#ifndef NIZK2_DOUBLE_COMMITMENT
#define NIZK2_DOUBLE_COMMITMENT 0
#endif
#if NIZK2_SMALL_COMMITMENT && NIZK2_DOUBLE_COMMITMENT
#error "Small-message and full-message commitment modes are mutually exclusive"
#endif

#endif
