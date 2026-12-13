#ifndef UNIODECK_BRIDGE_2B_H
#define UNIODECK_BRIDGE_2B_H

#include "agent_config.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UD_BRIDGE_2B_MAX_TEXT         4096u
#define UD_BRIDGE_2B_WATCHDOG_MS      300u
#define UD_BRIDGE_2B_PROBE_MS         50u
#define UD_BRIDGE_2B_IME_ID_MAX       64u

typedef struct ud_bridge_2b_client {
    char sock_path[UD_MAX_PATH_SHORT];
    int timeout_ms;
    bool available;
} ud_bridge_2b_client_t;

/*
 * Self-healing IME watchdog model for the 2B HelperBridge contract:
 * Persists the original default IME id to disk before activating the helper IME,
 * probes the agent's local liveness socket, and autonomously restores the
 * original IME within <= 300 ms upon disconnect, SIGKILL, or device reboot.
 */
typedef struct ud_bridge_2b_watchdog {
    pthread_mutex_t mu;
    bool initialized;
    char state_file[UD_MAX_PATH_SHORT];
    char agent_liveness_sock[UD_MAX_PATH_SHORT];
    char original_ime[UD_BRIDGE_2B_IME_ID_MAX];
    char helper_ime[UD_BRIDGE_2B_IME_ID_MAX];
    char active_ime[UD_BRIDGE_2B_IME_ID_MAX];
    uint32_t probe_interval_ms;
    uint32_t restore_deadline_ms;
    uint64_t last_alive_us;
    uint64_t restored_elapsed_ms;
    bool helper_active;
    bool restored;
} ud_bridge_2b_watchdog_t;

ud_status_t ud_bridge_2b_init(ud_bridge_2b_client_t *cli,
                              const char *sock_path,
                              int timeout_ms);
bool ud_bridge_2b_probe(ud_bridge_2b_client_t *cli);
ud_status_t ud_bridge_2b_commit_utf8(ud_bridge_2b_client_t *cli,
                                     const char *utf8_text,
                                     bool preserve_clipboard,
                                     char *err_buf,
                                     size_t err_cap);
ud_status_t ud_bridge_2b_clipboard_get(ud_bridge_2b_client_t *cli,
                                       char *out_text,
                                       size_t out_cap);
ud_status_t ud_bridge_2b_clipboard_set(ud_bridge_2b_client_t *cli,
                                       const char *utf8_text);

/* Watchdog persistence & <= 300 ms autonomous IME restore */
ud_status_t ud_bridge_2b_watchdog_init(ud_bridge_2b_watchdog_t *wd,
                                       const char *state_file,
                                       const char *agent_liveness_sock,
                                       const char *original_ime,
                                       const char *helper_ime);
void ud_bridge_2b_watchdog_destroy(ud_bridge_2b_watchdog_t *wd);
ud_status_t ud_bridge_2b_watchdog_activate_helper(ud_bridge_2b_watchdog_t *wd);
ud_status_t ud_bridge_2b_watchdog_tick(ud_bridge_2b_watchdog_t *wd,
                                       bool *out_restored);
ud_status_t ud_bridge_2b_watchdog_recover_after_reboot(ud_bridge_2b_watchdog_t *wd);
void ud_bridge_2b_watchdog_get_active_ime(ud_bridge_2b_watchdog_t *wd,
                                          char *out_buf,
                                          size_t out_cap);
uint64_t ud_bridge_2b_watchdog_restored_ms(ud_bridge_2b_watchdog_t *wd);

#ifdef __cplusplus
}
#endif

#endif /* UNIODECK_BRIDGE_2B_H */
