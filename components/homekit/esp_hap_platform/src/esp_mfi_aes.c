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
#include <string.h>
#include <sys/errno.h>

#include "psa/crypto.h"
#include "esp_log.h"

#include "esp_mfi_aes.h"

static const char* TAG = "mfi_aes_adapter";

/*!
 * @group AES 128-bit Counter Mode API

 * @abstract API to encrypt or decrypt using AES-128 in counter mode.
 *
 * Call esp_mfi_aes_ctr_init to initialize the context. Don't use the context until it has been initialized.
 * Call esp_mfi_aes_ctr_update to encrypt or decrypt N bytes of input and generate N bytes of output.
 * Call esp_mfi_aes_ctr_final to finalize the context. After finalizing, you must call AES_CTR_Init to use it again.
*/

typedef struct {
    uint8_t key[MFI_AES_CTR_SIZE];
    uint8_t nonce[MFI_AES_CTR_SIZE];
} aes_ctr_context_t;

/**
 * @bref Create AES context
 *
 * @param none
 *
 * @return the AES context point
 */
esp_mfi_aes_ctr_t esp_mfi_aes_ctr_new(void)
{
    aes_ctr_context_t *context = NULL;
    context = (aes_ctr_context_t *) malloc(sizeof(aes_ctr_context_t));
    return context;
}

/**
 * @bref Initialize AES context, include initialize the key and nonce
 *
 * @param incontext AES context point
 *        inkey AES key
 *        innonce AES nonce
 *
 * @return the result
 *      0 : successful
 *      others : failed
 */
int esp_mfi_aes_ctr_init(esp_mfi_aes_ctr_t incontext, const uint8_t inkey[MFI_AES_CTR_SIZE], const uint8_t innonce[MFI_AES_CTR_SIZE])
{
    int ret = 0;

    if (incontext == NULL)
        return -EINVAL;

    aes_ctr_context_t *context = incontext;

    memcpy(context->key, inkey, MFI_AES_CTR_SIZE);
    memcpy(context->nonce, innonce, MFI_AES_CTR_SIZE);

    return ret;
}

/**
 * @bref Update AES context
 *
 * @param incontext AES context point
 *        insrc the data point of update
 *        insrclen the data length
 *        indst the data pint of output
 *
 * @return the result
 *      0 : successful
 *      others : failed
 */
int esp_mfi_aes_ctr_update(esp_mfi_aes_ctr_t incontext, const void *insrc, uint16_t insrclen, void *indst)
{
    int ret = 0;

    if (incontext == NULL || insrc == NULL || indst == NULL)
        return -EINVAL;

    aes_ctr_context_t *context = incontext;
    psa_status_t status = psa_crypto_init();
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = 0;
    psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
    size_t output_length = 0;
    size_t finish_length = 0;

    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "mfi aes crypto init[%d]", (int)status);
        ret = -EINVAL;
        goto cleanup;
    }

    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_CTR);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, MFI_AES_CTR_SIZE * 8);

    status = psa_import_key(&attributes, context->key, MFI_AES_CTR_SIZE, &key_id);
    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "mfi aes import key[%d]", (int)status);
        ret = -EINVAL;
        goto cleanup;
    }

    status = psa_cipher_encrypt_setup(&operation, key_id, PSA_ALG_CTR);
    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "mfi aes setup[%d]", (int)status);
        ret = -EINVAL;
        goto cleanup;
    }

    status = psa_cipher_set_iv(&operation, context->nonce, MFI_AES_CTR_SIZE);
    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "mfi aes set iv[%d]", (int)status);
        ret = -EINVAL;
        goto cleanup;
    }

    status = psa_cipher_update(&operation, insrc, insrclen, indst, insrclen, &output_length);
    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "mfi aes update[%d]", (int)status);
        ret = -EINVAL;
        goto cleanup;
    }

    status = psa_cipher_finish(&operation, (uint8_t *) indst + output_length, insrclen - output_length, &finish_length);
    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "mfi aes finish[%d]", (int)status);
        ret = -EINVAL;
    }

cleanup:
    psa_reset_key_attributes(&attributes);
    psa_cipher_abort(&operation);
    if (key_id) {
        psa_destroy_key(key_id);
    }
    return ret;
}

/**
 * @bref Destroy AES context point
 *
 * @param incontext AES context point
 *
 * @return none
 */
void esp_mfi_aes_ctr_final(esp_mfi_aes_ctr_t incontext)
{
    if (incontext) {
        memset((aes_ctr_context_t *) incontext, 0, sizeof(aes_ctr_context_t));
        free(incontext);
    }
}
