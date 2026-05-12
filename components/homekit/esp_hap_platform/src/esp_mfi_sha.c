/*
 * ESPRESSIF MIT License
 *
 * Copyright (c) 2020 <ESPRESSIF SYSTEMS (SHANGHAI) PTE LTD>
 *
 * Permission is hereby granted for use on ESPRESSIF SYSTEMS products only, in which case,
 * it is free of charge, to any person obtaining a copy of this software and associated
 * documentation files (the "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the Software is furnished
 * to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or
 * substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
 * IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 */

#include <stdlib.h>

#include "psa/crypto.h"

#include "esp_mfi_sha.h"

typedef struct {
    psa_hash_operation_t operation;
    psa_algorithm_t alg;
} mfi_sha_context_t;

static esp_mfi_sha_ctx_t esp_mfi_sha_new(psa_algorithm_t alg)
{
    mfi_sha_context_t *context = (mfi_sha_context_t *) calloc(1, sizeof(mfi_sha_context_t));
    if (!context) {
        return NULL;
    }
    context->operation = (psa_hash_operation_t) PSA_HASH_OPERATION_INIT;
    context->alg = alg;
    psa_crypto_init();
    return context;
}

static void esp_mfi_sha_free(esp_mfi_sha_ctx_t ctx)
{
    if (ctx) {
        mfi_sha_context_t *context = (mfi_sha_context_t *) ctx;
        psa_hash_abort(&context->operation);
        free(ctx);
    }
}

static void esp_mfi_sha_init_common(esp_mfi_sha_ctx_t ctx)
{
    if (ctx == NULL) {
        return;
    }

    mfi_sha_context_t *context = (mfi_sha_context_t *) ctx;
    psa_hash_abort(&context->operation);
    context->operation = (psa_hash_operation_t) PSA_HASH_OPERATION_INIT;
    psa_hash_setup(&context->operation, context->alg);
}

static void esp_mfi_sha_update_common(esp_mfi_sha_ctx_t ctx, const uint8_t *input, int len)
{
    if (ctx == NULL || input == NULL || len < 0) {
        return;
    }

    mfi_sha_context_t *context = (mfi_sha_context_t *) ctx;
    psa_hash_update(&context->operation, input, len);
}

static void esp_mfi_sha_final_common(esp_mfi_sha_ctx_t ctx, uint8_t *digest)
{
    if (ctx == NULL || digest == NULL) {
        return;
    }

    mfi_sha_context_t *context = (mfi_sha_context_t *) ctx;
    size_t digest_len = 0;
    psa_hash_finish(&context->operation, digest, PSA_HASH_LENGTH(context->alg), &digest_len);
}

/**
 * @bref Create SHA1 context
 *
 * @param none
 *
 * @return the SHA1 context point
 */
esp_mfi_sha_ctx_t esp_mfi_sha1_new(void)
{
    return esp_mfi_sha_new(PSA_ALG_SHA_1);
}

/**
 * @bref Free SHA1 context
 *
 * @param ctx the SHA1 context point
 *
 * @return none
 */
void esp_mfi_sha1_free(esp_mfi_sha_ctx_t ctx)
{
    esp_mfi_sha_free(ctx);
}

/**
 * @bref Init SHA1 context
 *
 * @param ctx the SHA1 context point
 *
 * @return none
 */
void esp_mfi_sha1_init(esp_mfi_sha_ctx_t ctx)
{
    esp_mfi_sha_init_common(ctx);
}

/**
 * @bref Update SHA1 context
 *
 * @param ctx the SHA1 context point
 *        msg input data point
 *        len input data length
 *
 * @return none
 */
void esp_mfi_sha1_update(esp_mfi_sha_ctx_t ctx, const uint8_t * msg, int len)
{
    esp_mfi_sha_update_common(ctx, msg, len);
}

/**
 * @bref Final SHA1 context
 *
 * @param digest output data point
 *        ctx the SHA1 context point
 *
 * @return none
 */
void esp_mfi_sha1_final(esp_mfi_sha_ctx_t ctx, uint8_t *digest)
{
    esp_mfi_sha_final_common(ctx, digest);
}

/*
 * SHA256 declarations
 */

/**
 * @bref Create SHA256 context
 *
 * @param none
 *
 * @return the SHA256 context point
 */
esp_mfi_sha_ctx_t esp_mfi_sha256_new(void)
{
    return esp_mfi_sha_new(PSA_ALG_SHA_256);
}

/**
 * @bref Free SHA256 context
 *
 * @param ctx the SHA256 context point
 *
 * @return none
 */
void esp_mfi_sha256_free(esp_mfi_sha_ctx_t ctx)
{
    esp_mfi_sha_free(ctx);
}

/**
 * @bref Init SHA256 context
 *
 * @param ctx the SHA256 context point
 *
 * @return none
 */
void esp_mfi_sha256_init(esp_mfi_sha_ctx_t ctx)
{
    esp_mfi_sha_init_common(ctx);
}

/**
 * @bref Update SHA256 context
 *
 * @param ctx the SHA256 context point
 *        msg input data point
 *        len input data length
 *
 * @return none
 */
void esp_mfi_sha256_update(esp_mfi_sha_ctx_t ctx, const uint8_t *input, int len)
{
    esp_mfi_sha_update_common(ctx, input, len);
}

/**
 * @bref Final SHA256 context
 *
 * @param digest output data point
 *        ctx the SHA256 context point
 *
 * @return none
 */
void esp_mfi_sha256_final(esp_mfi_sha_ctx_t ctx, uint8_t *digest)
{
    esp_mfi_sha_final_common(ctx, digest);
}

/*
 * SHA512 declarations
 */

/**
 * @bref Create SHA512 context
 *
 * @param none
 *
 * @return the SHA512 context point
 */
esp_mfi_sha_ctx_t esp_mfi_sha512_new(void)
{
    return esp_mfi_sha_new(PSA_ALG_SHA_512);
}

/**
 * @bref Free SHA512 context
 *
 * @param ctx the SHA512 context point
 *
 * @return none
 */
void esp_mfi_sha512_free(esp_mfi_sha_ctx_t ctx)
{
    esp_mfi_sha_free(ctx);
}

/**
 * @bref Init SHA512 context
 *
 * @param ctx the SHA512 context point
 *
 * @return none
 */
void esp_mfi_sha512_init(esp_mfi_sha_ctx_t ctx)
{
    esp_mfi_sha_init_common(ctx);
}

/**
 * @bref Update SHA512 context
 *
 * @param ctx the SHA512 context point
 *        msg input data point
 *        len input data length
 *
 * @return none
 */
void esp_mfi_sha512_update(esp_mfi_sha_ctx_t ctx, const uint8_t *input, int len)
{
    esp_mfi_sha_update_common(ctx, input, len);
}

/**
 * @bref Final SHA512 context
 *
 * @param digest output data point
 *        ctx the SHA512 context point
 *
 * @return none
 */
void esp_mfi_sha512_final(esp_mfi_sha_ctx_t ctx, uint8_t *digest)
{
    esp_mfi_sha_final_common(ctx, digest);
}
