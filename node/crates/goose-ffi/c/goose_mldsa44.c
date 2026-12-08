/* ML-DSA-44 (FIPS 204) for the GOOSECOIN node: a thin shim over mldsa-native, built as one file.
 *
 * Same construction and exported names as chain/pqc/goose_mldsa.c (the library the Python code
 * calls through ctypes), so the Rust node and the Python tools sign and verify identically:
 *   - keypair from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal),
 *   - sign / verify with the "internal" API and an explicit prefix 0x00 || len(ctx) || ctx
 *     (pure ML-DSA); the caller builds the prefix, the caller supplies the 32 rnd bytes,
 *   - 0 means success.
 *
 * Portable C backend only: no MLD_CONFIG_USE_NATIVE_BACKEND_* is defined.
 * Everything inside mldsa-native is prefixed goose_mldsa44_impl_, so another parameter set can
 * be linked next to it later under its own prefix. Only the goose_mldsa44_* names below are
 * visible to the linker.
 */
#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NAMESPACE_PREFIX goose_mldsa44_impl
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_NO_RANDOMIZED_API
#include "mldsa_native.c"
#include "mldsa_native.h"

int goose_mldsa44_sizes(size_t out[4])
{
  out[0] = MLDSA44_PUBLICKEYBYTES;
  out[1] = MLDSA44_SECRETKEYBYTES;
  out[2] = MLDSA44_BYTES;
  out[3] = 32; /* seed */
  return 0;
}

int goose_mldsa44_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
  return goose_mldsa44_impl_keypair_internal(pk, sk, seed);
}

int goose_mldsa44_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pre,
                       size_t prelen, const uint8_t *rnd, const uint8_t *sk)
{
  return goose_mldsa44_impl_signature_internal(sig, m, mlen, pre, prelen, rnd, sk, 0);
}

int goose_mldsa44_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pre,
                         size_t prelen, const uint8_t *pk)
{
  return goose_mldsa44_impl_verify_internal(sig, m, mlen, pre, prelen, pk, 0);
}
