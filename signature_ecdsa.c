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

#include <string.h>

#include <mbedtls/asn1write.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/error.h>

#include "signature_ecdsa.h"

int pv_signature_ecdsa_raw_to_der(const unsigned char *raw, size_t raw_len,
				  unsigned char *der, size_t der_size,
				  size_t *der_len)
{
	mbedtls_mpi r, s;
	size_t half = raw_len / 2, len = 0;
	unsigned char *p = der + der_size;
	int ret, n;

	if (!raw_len || raw_len % 2)
		return MBEDTLS_ERR_ASN1_INVALID_DATA;

	mbedtls_mpi_init(&r);
	mbedtls_mpi_init(&s);

	// written backwards: s, r, then the SEQUENCE header
	ret = mbedtls_mpi_read_binary(&r, raw, half);
	if (!ret)
		ret = mbedtls_mpi_read_binary(&s, raw + half, half);
	if (ret)
		goto out;

	if ((n = mbedtls_asn1_write_mpi(&p, der, &s)) < 0)
		goto err;
	len += n;
	if ((n = mbedtls_asn1_write_mpi(&p, der, &r)) < 0)
		goto err;
	len += n;
	if ((n = mbedtls_asn1_write_len(&p, der, len)) < 0)
		goto err;
	len += n;
	n = mbedtls_asn1_write_tag(
		&p, der, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
	if (n < 0)
		goto err;
	len += n;

	memmove(der, p, len);
	*der_len = len;
	ret = 0;
	goto out;
err:
	ret = n;
out:
	mbedtls_mpi_free(&r);
	mbedtls_mpi_free(&s);
	return ret;
}

int pv_signature_pk_verify(mbedtls_pk_context *pk, mbedtls_md_type_t md_alg,
			   const unsigned char *hash, const unsigned char *sig,
			   size_t sig_len)
{
	unsigned char der[MBEDTLS_ECDSA_MAX_SIG_LEN(521)];
	size_t der_len;

	// JWS signatures for EC keys are raw r||s, mbedtls wants DER
	if (mbedtls_pk_can_do(pk, MBEDTLS_PK_ECDSA) &&
	    sig_len == 2 * ((mbedtls_pk_get_bitlen(pk) + 7) / 8) &&
	    !pv_signature_ecdsa_raw_to_der(sig, sig_len, der, sizeof(der),
					   &der_len) &&
	    !mbedtls_pk_verify(pk, md_alg, hash, 0, der, der_len))
		return 0;

	// as is, keeps accepting signatures that are already DER
	return mbedtls_pk_verify(pk, md_alg, hash, 0, sig, sig_len);
}
