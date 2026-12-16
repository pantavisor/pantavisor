/*
 * Copyright (c) 2026 Pantacor Ltd.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/version.h>
#if MBEDTLS_VERSION_MAJOR >= 3 &&                                              \
	(defined(MBEDTLS_PSA_CRYPTO_C) || defined(MBEDTLS_PSA_CRYPTO_CLIENT))
#include <psa/crypto.h>
#endif

#include "signature_ecdsa.h"

// Signatures and keys made with openssl; the *_short_r and *_short_s vectors
// of every curve have a leading zero byte in r or s, so their DER form has
// shorter integers than the raw form.
#include "signature_ecdsa.test.inc"

// Always evaluated, also with -DNDEBUG: the code under test runs inside it
#define CHECK(expr)                                                            \
	do {                                                                   \
		if (!(expr)) {                                                 \
			fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, \
				__LINE__, #expr);                              \
			exit(1);                                               \
		}                                                              \
	} while (0)

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

struct vector {
	const char *name;
	const char *pub;
	mbedtls_md_type_t md;
	const char *msg;
	const unsigned char *raw;
	size_t raw_len;
	const unsigned char *der;
	size_t der_len;
};

#define EC_VECTOR(tag, kind, mdtype)                                           \
	{ #tag "_" #kind,                                                      \
	  tag##_pub,                                                           \
	  mdtype,                                                              \
	  tag##_##kind##_msg,                                                  \
	  tag##_##kind##_raw,                                                  \
	  sizeof(tag##_##kind##_raw),                                          \
	  tag##_##kind##_der,                                                  \
	  sizeof(tag##_##kind##_der) }

static const struct vector ec_vectors[] = {
	EC_VECTOR(p256, plain, MBEDTLS_MD_SHA256),
	EC_VECTOR(p256, short_r, MBEDTLS_MD_SHA256),
	EC_VECTOR(p256, short_s, MBEDTLS_MD_SHA256),
	EC_VECTOR(p384, plain, MBEDTLS_MD_SHA384),
	EC_VECTOR(p384, short_r, MBEDTLS_MD_SHA384),
	EC_VECTOR(p384, short_s, MBEDTLS_MD_SHA384),
	EC_VECTOR(p521, plain, MBEDTLS_MD_SHA512),
	EC_VECTOR(p521, short_r, MBEDTLS_MD_SHA512),
	EC_VECTOR(p521, short_s, MBEDTLS_MD_SHA512),
};

static void load_key(mbedtls_pk_context *pk, const char *pem)
{
	mbedtls_pk_init(pk);
	CHECK(mbedtls_pk_parse_public_key(pk, (const unsigned char *)pem,
					  strlen(pem) + 1) == 0);
}

static void hash_msg(mbedtls_md_type_t md, const char *msg, unsigned char *hash)
{
	CHECK(mbedtls_md(mbedtls_md_info_from_type(md),
			 (const unsigned char *)msg, strlen(msg), hash) == 0);
}

static void test_ec(const struct vector *v)
{
	mbedtls_pk_context pk;
	unsigned char hash[64], sig[160], der[MBEDTLS_ECDSA_MAX_SIG_LEN(521)];
	size_t der_len;

	printf("=== %s ===\n", v->name);
	load_key(&pk, v->pub);
	hash_msg(v->md, v->msg, hash);

	// our DER form is what openssl produced
	CHECK(pv_signature_ecdsa_raw_to_der(v->raw, v->raw_len, der,
					    sizeof(der), &der_len) == 0);
	CHECK(der_len == v->der_len);
	CHECK(memcmp(der, v->der, der_len) == 0);

	// raw and DER both verify
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, v->raw, v->raw_len) ==
	      0);
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, v->der, v->der_len) ==
	      0);

	// one bit flipped in r, in s, in the hash and in the DER form
	memcpy(sig, v->raw, v->raw_len);
	sig[v->raw_len / 4] ^= 0x01;
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, sig, v->raw_len) != 0);

	memcpy(sig, v->raw, v->raw_len);
	sig[v->raw_len - 1] ^= 0x01;
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, sig, v->raw_len) != 0);

	memcpy(sig, v->der, v->der_len);
	sig[v->der_len - 2] ^= 0x01;
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, sig, v->der_len) != 0);

	memcpy(sig, v->raw, v->raw_len);
	hash[0] ^= 0x01;
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, sig, v->raw_len) != 0);
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, v->der, v->der_len) !=
	      0);

	// truncated and odd length signatures are refused
	hash[0] ^= 0x01;
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, v->raw,
				     v->raw_len - 1) != 0);
	CHECK(pv_signature_pk_verify(&pk, v->md, hash, v->raw, 0) != 0);

	mbedtls_pk_free(&pk);
}

static void test_raw_to_der_input(void)
{
	unsigned char raw[4] = { 1, 2, 3, 4 }, der[16];
	size_t der_len;

	printf("=== raw_to_der input ===\n");
	CHECK(pv_signature_ecdsa_raw_to_der(raw, 3, der, sizeof(der),
					    &der_len) != 0);
	CHECK(pv_signature_ecdsa_raw_to_der(raw, 0, der, sizeof(der),
					    &der_len) != 0);
	// buffer too small
	CHECK(pv_signature_ecdsa_raw_to_der(raw, 4, der, 4, &der_len) != 0);
	// r = 0x8002 gets a leading zero byte, s = 0x0004 is written minimal
	raw[0] = 0x80;
	raw[2] = 0x00;
	CHECK(pv_signature_ecdsa_raw_to_der(raw, 4, der, sizeof(der),
					    &der_len) == 0);
	CHECK(der_len == 10);
	CHECK(memcmp(der, "\x30\x08\x02\x03\x00\x80\x02\x02\x01\x04", 10) == 0);
}

static void test_rsa(void)
{
	mbedtls_pk_context pk;
	unsigned char hash[32], sig[sizeof(rsa_sig)];

	printf("=== rsa ===\n");
	load_key(&pk, rsa_pub);
	hash_msg(MBEDTLS_MD_SHA256, rsa_msg, hash);

	CHECK(pv_signature_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, rsa_sig,
				     sizeof(rsa_sig)) == 0);

	memcpy(sig, rsa_sig, sizeof(sig));
	sig[10] ^= 0x01;
	CHECK(pv_signature_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sig,
				     sizeof(sig)) != 0);

	hash[0] ^= 0x01;
	CHECK(pv_signature_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, rsa_sig,
				     sizeof(rsa_sig)) != 0);

	mbedtls_pk_free(&pk);
}

int main(void)
{
	size_t i;

#if MBEDTLS_VERSION_MAJOR >= 3 &&                                              \
	(defined(MBEDTLS_PSA_CRYPTO_C) || defined(MBEDTLS_PSA_CRYPTO_CLIENT))
	CHECK(psa_crypto_init() == PSA_SUCCESS);
#endif

	for (i = 0; i < ARRAY_LEN(ec_vectors); i++)
		test_ec(&ec_vectors[i]);
	test_raw_to_der_input();
	test_rsa();

	printf("OK\n");
	return 0;
}
