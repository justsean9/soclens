/*
 * Minimal native Linux GTK3 + WebKitGTK standalone window wrapper for SOCLens.
 *
 * Uses dlopen() at runtime so the binary compiles cleanly on any Linux host
 * with standard libc/libdl headers and gracefully exits with EX_CONFIG (78)
 * if GTK3 / WebKitGTK runtime libraries are unavailable on the target system.
 */

#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EX_CONFIG_STATUS 78

typedef int (*fn_gtk_init_check)(int *argc, char ***argv);
typedef void (*fn_gtk_main)(void);
typedef void (*fn_gtk_main_quit)(void);
typedef void *(*fn_gtk_window_new)(int type);
typedef void (*fn_gtk_window_set_title)(void *window, const char *title);
typedef void (*fn_gtk_window_set_default_size)(void *window, int w, int h);
typedef void (*fn_gtk_window_set_position)(void *window, int pos);
typedef void (*fn_gtk_window_set_wmclass)(void *window, const char *name, const char *cls);
typedef int (*fn_gtk_window_set_icon_from_file)(void *window, const char *filename, void **err);
typedef void (*fn_gtk_window_present)(void *window);
typedef void (*fn_gtk_container_add)(void *container, void *widget);
typedef void (*fn_gtk_widget_show_all)(void *widget);

typedef void (*fn_g_set_prgname)(const char *prgname);
typedef void (*fn_g_set_application_name)(const char *app_name);
typedef unsigned int (*fn_g_unix_signal_add)(int signum, int (*fn)(void *), void *user_data);
typedef unsigned long (*fn_g_signal_connect_data)(
    void *instance,
    const char *detailed_signal,
    void (*c_handler)(void),
    void *data,
    void (*destroy_data)(void *, void *),
    int connect_flags);
typedef int (*fn_g_type_check_instance_is_a)(void *instance, size_t iface_type);
typedef int (*fn_g_app_info_launch_default_for_uri)(const char *uri, void *ctx, void **err);

typedef void *(*fn_webkit_web_view_new)(void);
typedef void (*fn_webkit_web_view_load_uri)(void *web_view, const char *uri);
typedef void *(*fn_webkit_web_view_get_settings)(void *web_view);
typedef void (*fn_webkit_settings_set_bool)(void *settings, int enabled);
typedef void *(*fn_webkit_decision_get_action)(void *decision);
typedef void *(*fn_webkit_action_get_request)(void *action);
typedef const char *(*fn_webkit_request_get_uri)(void *request);
typedef void (*fn_webkit_policy_decision_fn)(void *decision);
typedef size_t (*fn_webkit_get_type)(void);

typedef struct {
    void *window;
    void *web_view;
    char origin[256];

    fn_gtk_main_quit gtk_main_quit;
    fn_gtk_window_present gtk_window_present;
    fn_g_app_info_launch_default_for_uri launch_uri;
    fn_g_type_check_instance_is_a type_is_a;
    fn_webkit_web_view_load_uri load_uri;
    fn_webkit_decision_get_action decision_get_action;
    fn_webkit_action_get_request action_get_request;
    fn_webkit_request_get_uri request_get_uri;
    fn_webkit_policy_decision_fn decision_ignore;
    fn_webkit_policy_decision_fn allow_permission;
    size_t clipboard_perm_type;
} AppState;

static AppState g_app;

static void extract_origin(const char *url, char *out, size_t out_sz) {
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

static int is_internal_url(const char *uri) {
    if (!uri || !*uri) {
        return 1;
    }
    if (strncmp(uri, "about:", 6) == 0 ||
        strncmp(uri, "blob:", 5) == 0 ||
        strncmp(uri, "data:", 5) == 0) {
        return 1;
    }
    if (g_app.origin[0] != '\0') {
        size_t orig_len = strlen(g_app.origin);
        if (strncmp(uri, g_app.origin, orig_len) == 0) {
            char next = uri[orig_len];
            if (next == '\0' || next == '/' || next == '?' || next == '#') {
                return 1;
            }
        }
    }
    return 0;
}

static void open_external_url(const char *uri) {
    if (!uri) {
        return;
    }
    if (strncmp(uri, "http://", 7) != 0 && strncmp(uri, "https://", 8) != 0) {
        return;
    }
    if (g_app.launch_uri) {
        g_app.launch_uri(uri, NULL, NULL);
    }
}

static void on_window_destroy(void *widget, void *user_data) {
    (void)widget;
    (void)user_data;
    if (g_app.gtk_main_quit) {
        g_app.gtk_main_quit();
    }
}

static int on_sigusr1(void *user_data) {
    (void)user_data;
    if (g_app.window && g_app.gtk_window_present) {
        g_app.gtk_window_present(g_app.window);
    }
    return 1; /* G_SOURCE_CONTINUE */
}

static int on_decide_policy(void *web_view, void *decision, int decision_type, void *user_data) {
    (void)web_view;
    (void)user_data;
    /* 0 = NAVIGATION_ACTION, 1 = NEW_WINDOW_ACTION */
    if (decision_type != 0 && decision_type != 1) {
        return 0;
    }
    if (!g_app.decision_get_action || !g_app.action_get_request || !g_app.request_get_uri) {
        return 0;
    }
    void *action = g_app.decision_get_action(decision);
    if (!action) {
        return 0;
    }
    void *req = g_app.action_get_request(action);
    const char *uri = req ? g_app.request_get_uri(req) : NULL;
    if (!uri) {
        return 0;
    }
    if (decision_type == 1 || !is_internal_url(uri)) {
        if (is_internal_url(uri) && g_app.load_uri) {
            g_app.load_uri(g_app.web_view, uri);
        } else {
            open_external_url(uri);
        }
        if (g_app.decision_ignore) {
            g_app.decision_ignore(decision);
        }
        return 1;
    }
    return 0;
}

static void *on_create_webview(void *web_view, void *navigation_action, void *user_data) {
    (void)web_view;
    (void)user_data;
    if (navigation_action && g_app.action_get_request && g_app.request_get_uri) {
        void *req = g_app.action_get_request(navigation_action);
        const char *uri = req ? g_app.request_get_uri(req) : NULL;
        if (uri) {
            if (is_internal_url(uri) && g_app.load_uri) {
                g_app.load_uri(g_app.web_view, uri);
            } else {
                open_external_url(uri);
            }
        }
    }
    return NULL;
}

static int on_permission_request(void *web_view, void *request, void *user_data) {
    (void)web_view;
    (void)user_data;
    if (g_app.clipboard_perm_type && g_app.type_is_a && g_app.allow_permission) {
        if (g_app.type_is_a(request, g_app.clipboard_perm_type)) {
            g_app.allow_permission(request);
            return 1;
        }
    }
    return 0;
}

static void *load_sym(void *lib, const char *name) {
    void *sym = dlsym(lib, name);
    if (!sym) {
        fprintf(stderr, "Missing symbol %s: %s\n", name, dlerror());
    }
    return sym;
}

static int read_url_from_stdin(char *buf, size_t buf_sz) {
    if (!fgets(buf, (int)buf_sz, stdin)) {
        return 0;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    return len > 0;
}

int main(int argc, char **argv) {
    const char *title = "SOCLens";
    const char *icon_path = NULL;
    const char *url_arg = NULL;
    int check_only = 0;
    int width = 1440;
    int height = 900;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: soclens-webview [--title TITLE] [--icon PATH] [--width W] [--height H] [--url URL | --check]\n");
            return 0;
        } else if (strcmp(argv[i], "--check") == 0) {
            check_only = 1;
        } else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) {
            title = argv[++i];
        } else if (strcmp(argv[i], "--icon") == 0 && i + 1 < argc) {
            icon_path = argv[++i];
        } else if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) {
            url_arg = argv[++i];
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            int parsed = atoi(argv[++i]);
            if (parsed >= 640) width = parsed;
        } else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) {
            int parsed = atoi(argv[++i]);
            if (parsed >= 480) height = parsed;
        }
    }

    char url_buf[4096];
    const char *target_url = url_arg;
    if (!check_only && (!target_url || !*target_url)) {
        if (!read_url_from_stdin(url_buf, sizeof(url_buf))) {
            fprintf(stderr, "SOCLens webview: expected target URL on stdin or --url.\n");
            return 2;
        }
        target_url = url_buf;
    }

    void *lib_glib = dlopen("libglib-2.0.so.0", RTLD_LAZY | RTLD_GLOBAL);
    void *lib_gobj = dlopen("libgobject-2.0.so.0", RTLD_LAZY | RTLD_GLOBAL);
    void *lib_gio = dlopen("libgio-2.0.so.0", RTLD_LAZY | RTLD_GLOBAL);
    void *lib_gtk = dlopen("libgtk-3.so.0", RTLD_LAZY | RTLD_GLOBAL);
    void *lib_webkit = dlopen("libwebkit2gtk-4.1.so.0", RTLD_LAZY | RTLD_GLOBAL);
    if (!lib_webkit) {
        lib_webkit = dlopen("libwebkit2gtk-4.0.so.37", RTLD_LAZY | RTLD_GLOBAL);
    }

    if (!lib_glib || !lib_gobj || !lib_gio || !lib_gtk || !lib_webkit) {
        fprintf(stderr, "SOCLens webview: GTK3 or WebKitGTK runtime unavailable.\n");
        return EX_CONFIG_STATUS;
    }

    fn_g_set_prgname p_set_prgname = (fn_g_set_prgname)load_sym(lib_glib, "g_set_prgname");
    fn_g_set_application_name p_set_app_name = (fn_g_set_application_name)load_sym(lib_glib, "g_set_application_name");
    fn_g_unix_signal_add p_unix_sig_add = (fn_g_unix_signal_add)load_sym(lib_glib, "g_unix_signal_add");
    fn_g_signal_connect_data p_signal_connect = (fn_g_signal_connect_data)load_sym(lib_gobj, "g_signal_connect_data");
    fn_gtk_init_check p_gtk_init = (fn_gtk_init_check)load_sym(lib_gtk, "gtk_init_check");
    fn_gtk_main p_gtk_main = (fn_gtk_main)load_sym(lib_gtk, "gtk_main");
    fn_gtk_window_new p_win_new = (fn_gtk_window_new)load_sym(lib_gtk, "gtk_window_new");
    fn_gtk_window_set_title p_win_title = (fn_gtk_window_set_title)load_sym(lib_gtk, "gtk_window_set_title");
    fn_gtk_window_set_default_size p_win_size = (fn_gtk_window_set_default_size)load_sym(lib_gtk, "gtk_window_set_default_size");
    fn_gtk_window_set_position p_win_pos = (fn_gtk_window_set_position)load_sym(lib_gtk, "gtk_window_set_position");
    fn_gtk_window_set_wmclass p_win_wmclass = (fn_gtk_window_set_wmclass)load_sym(lib_gtk, "gtk_window_set_wmclass");
    fn_gtk_window_set_icon_from_file p_win_icon = (fn_gtk_window_set_icon_from_file)load_sym(lib_gtk, "gtk_window_set_icon_from_file");
    fn_gtk_container_add p_container_add = (fn_gtk_container_add)load_sym(lib_gtk, "gtk_container_add");
    fn_gtk_widget_show_all p_show_all = (fn_gtk_widget_show_all)load_sym(lib_gtk, "gtk_widget_show_all");
    fn_webkit_web_view_new p_wv_new = (fn_webkit_web_view_new)load_sym(lib_webkit, "webkit_web_view_new");
    fn_webkit_web_view_get_settings p_wv_settings = (fn_webkit_web_view_get_settings)load_sym(lib_webkit, "webkit_web_view_get_settings");

    g_app.gtk_main_quit = (fn_gtk_main_quit)load_sym(lib_gtk, "gtk_main_quit");
    g_app.gtk_window_present = (fn_gtk_window_present)load_sym(lib_gtk, "gtk_window_present");
    g_app.launch_uri = (fn_g_app_info_launch_default_for_uri)load_sym(lib_gio, "g_app_info_launch_default_for_uri");
    g_app.type_is_a = (fn_g_type_check_instance_is_a)load_sym(lib_gobj, "g_type_check_instance_is_a");
    g_app.load_uri = (fn_webkit_web_view_load_uri)load_sym(lib_webkit, "webkit_web_view_load_uri");
    g_app.decision_get_action = (fn_webkit_decision_get_action)load_sym(lib_webkit, "webkit_navigation_policy_decision_get_navigation_action");
    g_app.action_get_request = (fn_webkit_action_get_request)load_sym(lib_webkit, "webkit_navigation_action_get_request");
    g_app.request_get_uri = (fn_webkit_request_get_uri)load_sym(lib_webkit, "webkit_uri_request_get_uri");
    g_app.decision_ignore = (fn_webkit_policy_decision_fn)load_sym(lib_webkit, "webkit_policy_decision_ignore");

    fn_webkit_settings_set_bool p_set_clipboard = (fn_webkit_settings_set_bool)dlsym(lib_webkit, "webkit_settings_set_javascript_can_access_clipboard");
    fn_webkit_settings_set_bool p_set_devtools = (fn_webkit_settings_set_bool)dlsym(lib_webkit, "webkit_settings_set_enable_developer_extras");
    fn_webkit_get_type p_clip_type = (fn_webkit_get_type)dlsym(lib_webkit, "webkit_clipboard_permission_request_get_type");
    g_app.allow_permission = (fn_webkit_policy_decision_fn)dlsym(lib_webkit, "webkit_permission_request_allow");
    if (p_clip_type) {
        g_app.clipboard_perm_type = p_clip_type();
    }

    if (!p_signal_connect || !p_gtk_init || !p_gtk_main || !p_win_new || !p_win_title ||
        !p_win_size || !p_container_add || !p_show_all || !p_wv_new ||
        !g_app.gtk_main_quit || !g_app.load_uri) {
        return EX_CONFIG_STATUS;
    }

    if (check_only) {
        return 0;
    }

    if (p_set_prgname) p_set_prgname("soclens");
    if (p_set_app_name) p_set_app_name(title);

    int init_argc = 1;
    char *init_argv_buf[] = { argv[0], NULL };
    char **init_argv = init_argv_buf;
    if (!p_gtk_init(&init_argc, &init_argv)) {
        fprintf(stderr, "SOCLens webview: graphical display unavailable.\n");
        return EX_CONFIG_STATUS;
    }

    extract_origin(target_url, g_app.origin, sizeof(g_app.origin));

    void *win = p_win_new(0); /* GTK_WINDOW_TOPLEVEL */
    if (!win) {
        return EX_CONFIG_STATUS;
    }
    g_app.window = win;
    p_win_title(win, title);
    p_win_size(win, width, height);
    if (p_win_pos) p_win_pos(win, 1); /* GTK_WIN_POS_CENTER */
    if (p_win_wmclass) p_win_wmclass(win, "soclens", "SOCLens");
    if (icon_path && *icon_path && p_win_icon) {
        p_win_icon(win, icon_path, NULL);
    }

    void *wv = p_wv_new();
    if (!wv) {
        return EX_CONFIG_STATUS;
    }
    g_app.web_view = wv;

    if (p_wv_settings) {
        void *settings = p_wv_settings(wv);
        if (settings) {
            if (p_set_clipboard) p_set_clipboard(settings, 1);
            if (p_set_devtools) p_set_devtools(settings, 1);
        }
    }

    p_signal_connect(win, "destroy", (void (*)(void))on_window_destroy, NULL, NULL, 0);
    p_signal_connect(wv, "decide-policy", (void (*)(void))on_decide_policy, NULL, NULL, 0);
    p_signal_connect(wv, "create", (void (*)(void))on_create_webview, NULL, NULL, 0);
    p_signal_connect(wv, "permission-request", (void (*)(void))on_permission_request, NULL, NULL, 0);
    if (p_unix_sig_add) {
        p_unix_sig_add(SIGUSR1, on_sigusr1, NULL);
    }

    p_container_add(win, wv);
    g_app.load_uri(wv, target_url);
    p_show_all(win);
    p_gtk_main();
    return 0;
}
