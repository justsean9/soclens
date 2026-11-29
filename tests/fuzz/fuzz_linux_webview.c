/*
 * libFuzzer + ASan target for SOCLens native Linux webview URL/origin helpers.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "linux_webview_url.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0) {
        soclens_extract_origin(NULL, NULL, 0);
        (void)soclens_is_internal_url(NULL, NULL);
        (void)soclens_is_external_http_url(NULL);
        return 0;
    }

    size_t cap = size > 4096 ? 4096 : size;
    size_t split = cap / 2;

    char *origin_input = (char *)malloc(split + 1);
    char *nav_input = (char *)malloc((cap - split) + 1);
    if (!origin_input || !nav_input) {
        free(origin_input);
        free(nav_input);
        return 0;
    }

    if (split > 0) {
        memcpy(origin_input, data, split);
    }
    origin_input[split] = '\0';

    size_t nav_len = cap - split;
    if (nav_len > 0) {
        memcpy(nav_input, data + split, nav_len);
    }
    nav_input[nav_len] = '\0';

    char origin_buf[256];
    char small_buf[8];
    char tiny_buf[1];

    soclens_extract_origin(origin_input, origin_buf, sizeof(origin_buf));
    soclens_extract_origin(origin_input, small_buf, sizeof(small_buf));
    soclens_extract_origin(origin_input, tiny_buf, sizeof(tiny_buf));

    (void)soclens_is_internal_url(nav_input, origin_buf);
    (void)soclens_is_internal_url(nav_input, "");
    (void)soclens_is_external_http_url(nav_input);

    free(origin_input);
    free(nav_input);
    return 0;
}
