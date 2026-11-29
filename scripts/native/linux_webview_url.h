/*
 * Pure C URL/origin parsing and routing helpers for SOCLens Linux WebKitGTK wrapper.
 * Shared between scripts/native/linux_webview.c and tests/fuzz/fuzz_linux_webview.c.
 */

#ifndef SOCLENS_LINUX_WEBVIEW_URL_H
#define SOCLENS_LINUX_WEBVIEW_URL_H

#include <stddef.h>
#include <string.h>

static inline void soclens_extract_origin(const char *url, char *out, size_t out_sz) {
    if (!out || out_sz == 0) {
        return;
    }
    out[0] = '\0';
    if (!url) {
        return;
    }
    const char *scheme_end = strstr(url, "://");
    if (!scheme_end) {
        return;
    }
    const char *host_start = scheme_end + 3;
    const char *path_start = host_start + strcspn(host_start, "/?#");
    size_t len = (size_t)(path_start - url);
    if (len >= out_sz) {
        return;
    }
    memcpy(out, url, len);
    out[len] = '\0';
}

static inline int soclens_is_internal_url(const char *uri, const char *app_origin) {
    if (!uri || !*uri) {
        return 1;
    }
    if (strncmp(uri, "about:", 6) == 0 ||
        strncmp(uri, "blob:", 5) == 0 ||
        strncmp(uri, "data:", 5) == 0) {
        return 1;
    }
    if (app_origin && app_origin[0] != '\0') {
        size_t orig_len = strlen(app_origin);
        if (strncmp(uri, app_origin, orig_len) == 0) {
            char next = uri[orig_len];
            if (next == '\0' || next == '/' || next == '?' || next == '#') {
                return 1;
            }
        }
    }
    return 0;
}

static inline int soclens_is_external_http_url(const char *uri) {
    if (!uri) {
        return 0;
    }
    return strncmp(uri, "http://", 7) == 0 || strncmp(uri, "https://", 8) == 0;
}

#endif /* SOCLENS_LINUX_WEBVIEW_URL_H */
