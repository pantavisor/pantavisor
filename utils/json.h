/*
 * Copyright (c) 2021-2022 Pantacor Ltd.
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

#ifndef UTILS_PV_JSON_H_
#define UTILS_PV_JSON_H_

#include <jsmn/jsmnutil.h>
#include <stdbool.h>

#define JSONB_STATIC
#include "json-build/json-build.h"

int pv_json_get_key_count(const char *buf, const char *key, jsmntok_t *tok,
			  int tokc);
char *pv_json_get_one_str(const char *buf, jsmntok_t **tok);
char *pv_json_format(const char *buf, int len);
int pv_json_get_value_int(const char *buf, const char *key, jsmntok_t *tok,
			  int tokc);
char *pv_json_get_value(const char *buf, const char *key, jsmntok_t *tok,
			int tokc);
const char *pv_json_get_value_ref(const char *buf, const char *key,
				  jsmntok_t *tok, int tokc, int *len);
// like pv_json_get_value, but only matches an immediate member of tok, never a same-named key nested in a member's value
char *pv_json_get_value_toplevel(const char *buf, const char *key,
				 jsmntok_t *tok, int tokc);
// advance past an array element's whole subtree by byte range (tok_end bounds the array); safe for nested object/array values, unlike a flat keycount*2 skip
jsmntok_t *pv_json_array_elem_next(jsmntok_t *t, jsmntok_t *tok_end,
				   int el_end);

char *pv_json_array_get_one_str(const char *buf, int *n, jsmntok_t **tok);

// the token after t and everything nested in it, or end on malformed input
jsmntok_t *pv_json_tok_next(jsmntok_t *t, jsmntok_t *end);
// the value of obj's immediate member key, or NULL if obj is not an object
jsmntok_t *pv_json_tok_member(const char *buf, jsmntok_t *obj, jsmntok_t *end,
			      const char *key);

bool pv_json_is_valid(const char *json);

struct pv_json_ser {
	jsonb b;
	size_t block_size;
	char *buf;
	size_t size;
};

void pv_json_ser_init(struct pv_json_ser *js, size_t size);

int pv_json_ser_object(struct pv_json_ser *js);
int pv_json_ser_object_pop(struct pv_json_ser *js);
int pv_json_ser_key(struct pv_json_ser *js, const char *key);
int pv_json_ser_array(struct pv_json_ser *js);
int pv_json_ser_array_pop(struct pv_json_ser *js);
int pv_json_ser_string(struct pv_json_ser *js, const char *value);
int pv_json_ser_bool(struct pv_json_ser *js, bool value);
int pv_json_ser_number(struct pv_json_ser *js, double value);
// fixed number of decimals, for values whose full double precision is noise
int pv_json_ser_number_fixed(struct pv_json_ser *js, double value,
			     int decimals);

char *pv_json_ser_str(struct pv_json_ser *js);

#endif /* UTILS_PV_JSON_H_ */
