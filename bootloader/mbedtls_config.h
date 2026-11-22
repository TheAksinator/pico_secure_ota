// mbedtls configuration for the bootloader: only what signature verification needs.
//
// Found by the SDK through pico_mbedtls_config.h, which does #include "mbedtls_config.h";
// bootloader/ is on the include path for that. Each option is documented, with its
// "Requires:", in ~/pico/pico-sdk/lib/mbedtls/include/mbedtls/mbedtls_config.h.
// Missing prerequisites stop the build with an #error from mbedtls/check_config.h.

#pragma once

// SHA-256 of the image. No prerequisites.
#define MBEDTLS_SHA256_C

// ECDSA signature check (library/ecdsa.c).
// Requires: ECP_C, ASN1_PARSE_C, ASN1_WRITE_C and at least one curve.
#define MBEDTLS_ECDSA_C

// Elliptic curve arithmetic (library/ecp.c). Requires: BIGNUM_C and a curve.
#define MBEDTLS_ECP_C

// The one curve we use: P-256, a.k.a. secp256r1 / prime256v1 (library/ecp_curves.c)
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED

// 256-bit integer maths under ECP (library/bignum.c). No prerequisites.
#define MBEDTLS_BIGNUM_C

// DER encoding/decoding (library/asn1parse.c, asn1write.c). ECDSA requires them for its
// DER-signature functions; we pass raw r and s, so the linker drops that code again.
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
