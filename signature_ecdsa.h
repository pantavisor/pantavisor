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
#ifndef PV_SIGNATURE_ECDSA_H
#define PV_SIGNATURE_ECDSA_H

#include <stddef.h>

#include <mbedtls/md.h>
#include <mbedtls/pk.h>

// Convert a raw r||s signature (RFC 7515) to ASN.1 DER. raw_len must be even.
int pv_signature_ecdsa_raw_to_der(const unsigned char *raw, size_t raw_len,
				  unsigned char *der, size_t der_size,
				  size_t *der_len);

// Verify a JWS signature: raw r||s for EC keys (DER is accepted as well),
// unchanged for other keys. Returns 0 on success, an mbedtls error otherwise.
int pv_signature_pk_verify(mbedtls_pk_context *pk, mbedtls_md_type_t md_alg,
			   const unsigned char *hash, const unsigned char *sig,
			   size_t sig_len);

#endif // PV_SIGNATURE_ECDSA_H
