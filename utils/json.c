/*
 * Copyright (c) 2021-2023 Pantacor Ltd.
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

#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

#include "json.h"
#include "json-build/json-build.h"

/*
 * private struct.
 */
struct json_format {
	char ch;
	int *off_dst;
	int *off_src;
	const char *src;
	char *dst;
	int (*format)(struct json_format *);
};

static char nibble_to_hexchar(char nibble_val)
{
	if (nibble_val <= 9)
		return '0' + nibble_val;
	nibble_val -= 10;
	return 'A' + nibble_val;
}

static int modify_to_json(struct json_format *json_fmt)
{
	char nibble_val;

	json_fmt->dst[(*json_fmt->off_dst)++] = '\\';
	json_fmt->dst[(*json_fmt->off_dst)++] = 'u';
	json_fmt->dst[(*json_fmt->off_dst)++] = '0';
	json_fmt->dst[(*json_fmt->off_dst)++] = '0';
	/*
	 * get the higher order byte nibble.
	 */
	nibble_val = (json_fmt->ch & 0xff) >> 4;
	json_fmt->dst[(*json_fmt->off_dst)++] = nibble_to_hexchar(nibble_val);
	/*
	 * get the lower order byte nibble.
	 */
	nibble_val = (json_fmt->ch & 0x0f);
	json_fmt->dst[(*json_fmt->off_dst)++] = nibble_to_hexchar(nibble_val);

	return 0;
}

static bool char_is_json_special(char ch)
{
	/* From RFC 7159, section 7 Strings
	 * All Unicode characters may be placed within the
	 * quotation marks, except for the characters that must be escaped:
	 * quotation mark, reverse solidus, and the control characters (U+0000
	 * through U+001F).
	 */

	switch (ch) {
	case 0x00 ... 0x1f:
	case '\\':
	case '\"':
		return true;
	default:
		return false;
	}
}

int pv_json_get_key_count(const char *buf, const char *key, jsmntok_t *tok,
			  int tokc)
{
	int count = 0;

	for (int i = 0; i < tokc; i++) {
		int n = tok[i].end - tok[i].start;
		int m = strlen(key);

		if (n == m && tok[i].type == JSMN_STRING &&
		    !strncmp(buf + tok[i].start, key, n)) {
			count += 1;
		}
	}

	return count;
}

char *pv_json_get_one_str(const char *buf, jsmntok_t **tok)
{
	int c;
	char *value = NULL;
	c = (*tok)->end - (*tok)->start;
	value = calloc(c + 1, sizeof(char));
	if (value)
		strncpy(value, buf + (*tok)->start, c);
	return value;
}

char *pv_json_array_get_one_str(const char *buf, int *n, jsmntok_t **tok)
{
	char *value = NULL;

	if (*n == 0)
		return NULL;
	value = pv_json_get_one_str(buf, tok);
	if (value) {
		(*tok)++;
		(*n)--;
	}
	return value;
}

jsmntok_t *pv_json_tok_next(jsmntok_t *t, jsmntok_t *end)
{
	int n;

	if (t >= end)
		return end;
	n = t->size;
	t++;
	while (n-- > 0 && t < end)
		t = pv_json_tok_next(t, end);
	return t;
}

jsmntok_t *pv_json_tok_member(const char *buf, jsmntok_t *obj, jsmntok_t *end,
			      const char *key)
{
	size_t klen = strlen(key);
	jsmntok_t *k;
	int n;

	if (obj >= end || obj->type != JSMN_OBJECT)
		return NULL;
	k = obj + 1;
	for (n = obj->size; n > 0 && k + 1 < end; n--) {
		if (k->type == JSMN_STRING &&
		    (size_t)(k->end - k->start) == klen &&
		    !strncmp(buf + k->start, key, klen))
			return k + 1;
		k = pv_json_tok_next(k, end);
	}
	return NULL;
}

int pv_json_get_value_int(const char *buf, const char *key, jsmntok_t *tok,
			  int tokc)
{
	int i;
	int val = 0;
	int t = -1;

	for (i = 0; i < tokc; i++) {
		int n = tok[i].end - tok[i].start;
		int m = strlen(key);
		if ((n == m) && (tok[i].type == JSMN_STRING) &&
		    !strncmp(buf + tok[i].start, key, n)) {
			t = 1;
		} else if ((t == 1) && (tok[i].type == JSMN_PRIMITIVE)) {
			char *idval = malloc(n + 1);
			idval[n] = 0;
			strncpy(idval, buf + tok[i].start, n);
			val = atoi(idval);
			free(idval);
			return val;
		}
	}
	return val;
}

const char *pv_json_get_value_ref(const char *buf, const char *key,
                                 jsmntok_t *tok, int tokc, int *len)
{
      int i;
      int t = -1;

      for (i = 0; i < tokc; i++) {
              int n = tok[i].end - tok[i].start;
              int m = strlen(key);
              if (n == m && tok[i].type == JSMN_STRING &&
                  !strncmp(buf + tok[i].start, key, n)) {
                      t = 1;
              } else if (t == 1) {
                      *len = n;
                      return buf + tok[i].start;
              }
      }

      *len = 0;
      return NULL;
}

char *pv_json_get_value(const char *buf, const char *key, jsmntok_t *tok,
			int tokc)
{
	int len = 0;
	const char *ref = pv_json_get_value_ref(buf, key, tok, tokc, &len);
	if (!ref)
		return NULL;

	char *val = calloc(len + 1, sizeof(char));
	if (!val)
		return NULL;

	memcpy(val, ref, len);
	return val;
}

char *pv_json_get_value_toplevel(const char *buf, const char *key,
				 jsmntok_t *tok, int tokc)
{
	jsmntok_t **keys, **k;
	jsmntok_t *val_tok = NULL;
	char *ret = NULL;
	size_t klen = strlen(key);

	(void)tokc;

	keys = jsmnutil_get_object_keys(buf, tok);
	if (!keys)
		return NULL;

	for (k = keys; *k; k++) {
		size_t n = (size_t)((*k)->end - (*k)->start);
		if (n == klen && !strncmp(buf + (*k)->start, key, n)) {
			val_tok = (*k) + 1;
			break;
		}
	}

	if (val_tok)
		ret = pv_json_get_one_str(buf, &val_tok);

	jsmnutil_tokv_free(keys);
	return ret;
}

jsmntok_t *pv_json_array_elem_next(jsmntok_t *t, jsmntok_t *tok_end, int el_end)
{
	t++;
	while (t < tok_end && t->start < el_end)
		t++;
	return t;
}

char *pv_json_format(const char *buf, int len)
{
	char *json_string = NULL;
	int idx = 0;
	int json_str_idx = 0;

	if (len > 0) //We make enough room for worst case.
		json_string =
			calloc((len * 6) + 1, sizeof(char)); //Add 1 for '\0'.

	if (!json_string)
		goto out;
	while (len > idx) {
		if (char_is_json_special(buf[idx])) {
			struct json_format json_fmt = {
				.src = buf,
				.dst = json_string,
				.off_dst = &json_str_idx,
				.off_src = &idx,
				.ch = buf[idx],
				.format = modify_to_json
			};
			json_fmt.format(&json_fmt);
		} else
			json_string[json_str_idx++] = buf[idx];
		idx++;
	}
out:
	if (json_string) {
		char *shrinked = realloc(json_string, strlen(json_string) + 1);
		if (shrinked)
			json_string = shrinked;
	}
	return json_string;
}

bool pv_json_is_valid(const char *json)
{
	bool ret = false;

	int tokc;
	jsmntok_t *tokv = NULL;

	if (jsmnutil_parse_json(json, &tokv, &tokc) < 0)
		goto out;

	// this way, we don't take plain strings as valid, as that
	// is considered JSMN_PRIMITIVE by the library
	if ((tokv->type != JSMN_OBJECT) && (tokv->type != JSMN_ARRAY))
		goto out;

	ret = true;

out:
	if (tokv)
		free(tokv);
	return ret;
}

void pv_json_ser_init(struct pv_json_ser *js, size_t size)
{
	if (!js)
		return;

	memset(js, 0, sizeof(struct pv_json_ser));

	jsonb_init(&js->b);
	js->buf = calloc(size, sizeof(char));
	if (!js->buf)
		return;

	js->size = size;
	js->block_size = size;
}

static int pv_json_ser_resize(struct pv_json_ser *js)
{
	char *new = NULL;

	new = realloc(js->buf, (js->size + js->block_size) * sizeof(char));
	if (!new)
		return -1;

	js->buf = new;
	js->size += js->block_size;
	return 0;
}

int pv_json_ser_object(struct pv_json_ser *js)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	ret = jsonb_object(&js->b, js->buf, js->size);
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_object(&js->b, js->buf, js->size);
	}

	return ret;
}

int pv_json_ser_object_pop(struct pv_json_ser *js)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	ret = jsonb_object_pop(&js->b, js->buf, js->size);
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_object_pop(&js->b, js->buf, js->size);
	}

	return ret;
}

int pv_json_ser_key(struct pv_json_ser *js, const char *key)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	ret = jsonb_key(&js->b, js->buf, js->size, key, strlen(key));
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_key(&js->b, js->buf, js->size, key, strlen(key));
	}

	return ret;
}

int pv_json_ser_array(struct pv_json_ser *js)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	ret = jsonb_array(&js->b, js->buf, js->size);
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_array(&js->b, js->buf, js->size);
	}

	return ret;
}

int pv_json_ser_array_pop(struct pv_json_ser *js)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	ret = jsonb_array_pop(&js->b, js->buf, js->size);
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_array_pop(&js->b, js->buf, js->size);
	}

	return ret;
}

static int pv_json_ser_null(struct pv_json_ser *js)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	ret = jsonb_null(&js->b, js->buf, js->size);
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_null(&js->b, js->buf, js->size);
	}

	return ret;
}

int pv_json_ser_string(struct pv_json_ser *js, const char *value)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	if (!value)
		return pv_json_ser_null(js);

	ret = jsonb_string(&js->b, js->buf, js->size, value, strlen(value));
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_string(&js->b, js->buf, js->size, value,
				   strlen(value));
	}

	return ret;
}

int pv_json_ser_bool(struct pv_json_ser *js, bool value)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	ret = jsonb_bool(&js->b, js->buf, js->size, value);
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_bool(&js->b, js->buf, js->size, value);
	}

	return ret;
}

int pv_json_ser_number(struct pv_json_ser *js, double value)
{
	jsonbcode ret;

	if (!js || !js->size)
		return -1;

	ret = jsonb_number(&js->b, js->buf, js->size, value);
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_number(&js->b, js->buf, js->size, value);
	}

	return ret;
}

// jsonb_number renders with "%.17G", which turns a value like 89.49 into
// 89.489999999999995. Format the token ourselves when that noise is not wanted.
int pv_json_ser_number_fixed(struct pv_json_ser *js, double value, int decimals)
{
	jsonbcode ret;
	char token[64];

	if (!js || !js->size)
		return -1;

	int len = snprintf(token, sizeof(token), "%.*f", decimals, value);
	if (len < 0 || len >= (int)sizeof(token))
		return -1;

	ret = jsonb_token(&js->b, js->buf, js->size, token, len);
	while (ret == JSONB_ERROR_NOMEM) {
		if (pv_json_ser_resize(js))
			return -1;
		ret = jsonb_token(&js->b, js->buf, js->size, token, len);
	}

	return ret;
}

char *pv_json_ser_str(struct pv_json_ser *js)
{
	return js->buf;
}
