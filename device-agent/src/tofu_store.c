#define _GNU_SOURCE
#include "noise_ik.h"

#include "monocypher.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool is_all_zero_32(const uint8_t key[UD_NOISE_KEY_LEN])
{
    uint8_t acc = 0u;
    for (size_t i = 0; i < UD_NOISE_KEY_LEN; ++i) {
        acc |= key[i];
    }
    return acc == 0u;
}

static void hex_encode_bytes(const uint8_t *in, size_t n, char *out)
{
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[i * 2u] = k_hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_hex[in[i] & 0x0Fu];
    }
    out[n * 2u] = '\0';
}

static void hex_encode_32(const uint8_t in[32], char out[65])
{
    hex_encode_bytes(in, 32u, out);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool hex_decode_32(const char *hex, uint8_t out[32])
{
    if (hex == NULL || out == NULL || strnlen(hex, 65u) != 64u) {
        return false;
    }
    for (size_t i = 0; i < 32u; ++i) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            crypto_wipe(out, 32u);
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void sanitize_label(const char *in, char out[40])
{
    size_t j = 0u;
    if (in == NULL || in[0] == '\0') {
        ud_strlcpy(out, "host", 40u);
        return;
    }
    for (size_t i = 0; in[i] != '\0' && j + 1u < 40u; ++i) {
        unsigned char c = (unsigned char)in[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
            out[j++] = (char)c;
        }
    }
    if (j == 0u) {
        ud_strlcpy(out, "host", 40u);
    } else {
        out[j] = '\0';
    }
}

static ud_status_t write_full_fd(int fd, const char *buf, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            return UD_ERR_IO;
        }
        off += (size_t)n;
    }
    return UD_OK;
}

static ud_status_t fsync_parent_dir(const char *file_path)
{
    char dir_path[UD_MAX_PATH_SHORT];
    const char *slash = strrchr(file_path, '/');
    if (slash == NULL) {
        ud_strlcpy(dir_path, ".", sizeof(dir_path));
    } else if (slash == file_path) {
        ud_strlcpy(dir_path, "/", sizeof(dir_path));
    } else {
        size_t dlen = (size_t)(slash - file_path);
        if (dlen >= sizeof(dir_path)) {
            return UD_ERR_BOUNDS;
        }
        memcpy(dir_path, file_path, dlen);
        dir_path[dlen] = '\0';
    }

    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        return (errno == ELOOP) ? UD_ERR_AUTH : UD_ERR_IO;
    }
    int rc = fsync(dfd);
    int saved_err = errno;
    close(dfd);
    if (rc != 0 && saved_err != EINVAL && saved_err != EROFS) {
        return UD_ERR_IO;
    }
    return UD_OK;
}

static ud_status_t tofu_save_locked(const ud_tofu_store_t *store)
{
    if (store->store_path[0] == '\0') {
        return UD_OK;
    }

    ud_uds_init_umask_0077();

    char tmp_path[UD_MAX_PATH_SHORT + 32u];
    int fd = -1;
    for (int attempt = 0; attempt < 4; ++attempt) {
        uint8_t rnd[8];
        char rnd_hex[17];
        ud_status_t rst = ud_random_bytes(rnd, sizeof(rnd));
        if (rst != UD_OK) {
            return rst;
        }
        hex_encode_bytes(rnd, sizeof(rnd), rnd_hex);
        crypto_wipe(rnd, sizeof(rnd));

        int nw = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%s",
                          store->store_path, rnd_hex);
        crypto_wipe(rnd_hex, sizeof(rnd_hex));
        if (nw <= 0 || (size_t)nw >= sizeof(tmp_path)) {
            return UD_ERR_BOUNDS;
        }

        /* Atomic 0600 exclusive file creation without following symlinks */
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return (errno == ELOOP) ? UD_ERR_AUTH : UD_ERR_IO;
        }
    }
    if (fd < 0) {
        return UD_ERR_IO;
    }

    char line[256];
    char hex[65];

    ud_status_t st = write_full_fd(fd, "UNIODECK_TOFU_V1\n", 17u);
    if (st == UD_OK) {
        hex_encode_32(store->device_static_priv, hex);
        int n = snprintf(line, sizeof(line), "DEV %s\n", hex);
        if (n > 0 && (size_t)n < sizeof(line)) {
            st = write_full_fd(fd, line, (size_t)n);
        } else {
            st = UD_ERR_BOUNDS;
        }
    }

    for (size_t i = 0; st == UD_OK && i < UD_TOFU_MAX_HOSTS; ++i) {
        if (!store->hosts[i].used) {
            continue;
        }
        hex_encode_32(store->hosts[i].pubkey, hex);
        int n = snprintf(line, sizeof(line), "HOST %s %llu %s\n",
                         hex,
                         (unsigned long long)store->hosts[i].paired_at_ms,
                         store->hosts[i].label);
        if (n > 0 && (size_t)n < sizeof(line)) {
            st = write_full_fd(fd, line, (size_t)n);
        } else {
            st = UD_ERR_BOUNDS;
        }
    }

    crypto_wipe(line, sizeof(line));
    crypto_wipe(hex, sizeof(hex));

    if (st == UD_OK) {
        if (fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
            st = UD_ERR_IO;
        }
    }
    if (close(fd) != 0 && st == UD_OK) {
        st = UD_ERR_IO;
    }

    if (st != UD_OK) {
        (void)unlink(tmp_path);
        return st;
    }
    if (rename(tmp_path, store->store_path) != 0) {
        (void)unlink(tmp_path);
        return UD_ERR_IO;
    }
    return fsync_parent_dir(store->store_path);
}

typedef struct tofu_parsed {
    uint8_t device_static_priv[UD_NOISE_KEY_LEN];
    uint8_t device_static_pub[UD_NOISE_KEY_LEN];
    ud_tofu_entry_t hosts[UD_TOFU_MAX_HOSTS];
    size_t host_count;
} tofu_parsed_t;

static ud_status_t tofu_load_locked(ud_tofu_store_t *store)
{
    if (store->store_path[0] == '\0') {
        return UD_ERR_NOT_FOUND;
    }
    int fd = open(store->store_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            return UD_ERR_NOT_FOUND;
        }
        return (errno == ELOOP) ? UD_ERR_AUTH : UD_ERR_IO;
    }

    struct stat st_file;
    if (fstat(fd, &st_file) != 0) {
        close(fd);
        return UD_ERR_IO;
    }
    if (!S_ISREG(st_file.st_mode) ||
        st_file.st_uid != geteuid() ||
        (st_file.st_mode & 0777) != 0600) {
        close(fd);
        return UD_ERR_AUTH;
    }

    char buf[4096];
    size_t total = 0u;
    for (;;) {
        if (total >= sizeof(buf) - 1u) {
            char extra = 0;
            ssize_t er = read(fd, &extra, 1u);
            if (er < 0 && errno == EINTR) {
                continue;
            }
            if (er > 0) {
                close(fd);
                crypto_wipe(buf, sizeof(buf));
                return UD_ERR_BOUNDS;
            }
            break;
        }
        ssize_t n = read(fd, buf + total, (sizeof(buf) - 1u) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            crypto_wipe(buf, sizeof(buf));
            return UD_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);

    if (total == 0u || memchr(buf, '\0', total) != NULL) {
        crypto_wipe(buf, sizeof(buf));
        return UD_ERR_PROTOCOL;
    }
    buf[total] = '\0';

    tofu_parsed_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    bool saw_header = false;
    bool saw_dev = false;
    ud_status_t parse_st = UD_OK;

    char *saveptr = NULL;
    char *line = strtok_r(buf, "\n", &saveptr);
    while (line != NULL) {
        if (strcmp(line, "UNIODECK_TOFU_V1") == 0) {
            if (saw_header) {
                parse_st = UD_ERR_PROTOCOL;
                break;
            }
            saw_header = true;
        } else if (strncmp(line, "DEV ", 4u) == 0) {
            if (saw_dev || !hex_decode_32(line + 4u, parsed.device_static_priv) ||
                is_all_zero_32(parsed.device_static_priv)) {
                parse_st = UD_ERR_PROTOCOL;
                break;
            }
            crypto_x25519_public_key(parsed.device_static_pub, parsed.device_static_priv);
            saw_dev = true;
        } else if (strncmp(line, "HOST ", 5u) == 0) {
            if (parsed.host_count >= UD_TOFU_MAX_HOSTS) {
                parse_st = UD_ERR_PROTOCOL;
                break;
            }
            const char *p = line + 5u;
            if (strnlen(p, 66u) < 65u || p[64] != ' ') {
                parse_st = UD_ERR_PROTOCOL;
                break;
            }
            char pk_hex[65];
            memcpy(pk_hex, p, 64u);
            pk_hex[64] = '\0';
            uint8_t pk[32];
            bool ok_pk = hex_decode_32(pk_hex, pk);
            crypto_wipe(pk_hex, sizeof(pk_hex));
            if (!ok_pk || is_all_zero_32(pk)) {
                crypto_wipe(pk, sizeof(pk));
                parse_st = UD_ERR_PROTOCOL;
                break;
            }
            const char *ts_str = p + 65u;
            char *endp = NULL;
            errno = 0;
            unsigned long long ts = strtoull(ts_str, &endp, 10);
            if (errno == ERANGE || endp == ts_str || (*endp != ' ' && *endp != '\0')) {
                crypto_wipe(pk, sizeof(pk));
                parse_st = UD_ERR_PROTOCOL;
                break;
            }
            const char *lbl = (*endp == ' ') ? (endp + 1u) : "host";
            char clean_lbl[40];
            sanitize_label(lbl, clean_lbl);

            /* Reject duplicate keys or conflicting labels inside the persisted file */
            bool dup = false;
            for (size_t j = 0; j < parsed.host_count; ++j) {
                if (crypto_verify32(parsed.hosts[j].pubkey, pk) == 0 ||
                    strcmp(parsed.hosts[j].label, clean_lbl) == 0) {
                    dup = true;
                    break;
                }
            }
            if (dup) {
                crypto_wipe(pk, sizeof(pk));
                parse_st = UD_ERR_PROTOCOL;
                break;
            }

            ud_tofu_entry_t *e = &parsed.hosts[parsed.host_count];
            memcpy(e->pubkey, pk, 32u);
            crypto_wipe(pk, sizeof(pk));
            e->paired_at_ms = (uint64_t)ts;
            ud_strlcpy(e->label, clean_lbl, sizeof(e->label));
            e->used = true;
            parsed.host_count++;
        } else {
            parse_st = UD_ERR_PROTOCOL;
            break;
        }
        line = strtok_r(NULL, "\n", &saveptr);
    }

    crypto_wipe(buf, sizeof(buf));
    if (parse_st != UD_OK || !saw_header || !saw_dev) {
        crypto_wipe(&parsed, sizeof(parsed));
        return (parse_st != UD_OK) ? parse_st : UD_ERR_PROTOCOL;
    }

    /* Commit validated temporary snapshot into live store */
    memcpy(store->device_static_priv, parsed.device_static_priv, UD_NOISE_KEY_LEN);
    memcpy(store->device_static_pub, parsed.device_static_pub, UD_NOISE_KEY_LEN);
    memcpy(store->hosts, parsed.hosts, sizeof(store->hosts));
    store->host_count = parsed.host_count;

    crypto_wipe(&parsed, sizeof(parsed));
    return UD_OK;
}

ud_status_t ud_tofu_init(ud_tofu_store_t *store, const char *store_path)
{
    if (store == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(store, 0, sizeof(*store));
    if (pthread_mutex_init(&store->mu, NULL) != 0) {
        return UD_ERR_IO;
    }
    if (store_path != NULL && store_path[0] != '\0') {
        if (ud_strlcpy(store->store_path, store_path, sizeof(store->store_path)) >=
            sizeof(store->store_path)) {
            pthread_mutex_destroy(&store->mu);
            return UD_ERR_BOUNDS;
        }
    }

    ud_status_t st = tofu_load_locked(store);
    if (st == UD_ERR_NOT_FOUND) {
        st = ud_noise_keygen(store->device_static_priv, store->device_static_pub);
        if (st != UD_OK) {
            crypto_wipe(store->device_static_priv, sizeof(store->device_static_priv));
            pthread_mutex_destroy(&store->mu);
            return st;
        }
        st = tofu_save_locked(store);
        if (st != UD_OK) {
            crypto_wipe(store->device_static_priv, sizeof(store->device_static_priv));
            crypto_wipe(store->device_static_pub, sizeof(store->device_static_pub));
            pthread_mutex_destroy(&store->mu);
            return st;
        }
    } else if (st != UD_OK) {
        crypto_wipe(store->device_static_priv, sizeof(store->device_static_priv));
        crypto_wipe(store->device_static_pub, sizeof(store->device_static_pub));
        crypto_wipe(store->hosts, sizeof(store->hosts));
        pthread_mutex_destroy(&store->mu);
        return st;
    }

    store->initialized = true;
    return UD_OK;
}

void ud_tofu_destroy(ud_tofu_store_t *store)
{
    if (store == NULL || !store->initialized) {
        return;
    }
    pthread_mutex_lock(&store->mu);
    crypto_wipe(store->device_static_priv, sizeof(store->device_static_priv));
    crypto_wipe(store->device_static_pub, sizeof(store->device_static_pub));
    crypto_wipe(store->hosts, sizeof(store->hosts));
    store->host_count = 0u;
    store->initialized = false;
    pthread_mutex_unlock(&store->mu);
    pthread_mutex_destroy(&store->mu);
}

ud_status_t ud_tofu_pair_host(ud_tofu_store_t *store,
                              const uint8_t host_pub[UD_NOISE_KEY_LEN],
                              const char *label)
{
    if (store == NULL || !store->initialized || host_pub == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (is_all_zero_32(host_pub)) {
        return UD_ERR_CRYPTO;
    }

    char clean_label[40];
    sanitize_label(label, clean_label);

    pthread_mutex_lock(&store->mu);

    /* 1. Check if key is already paired (idempotent) or label conflicts with another key */
    for (size_t i = 0; i < UD_TOFU_MAX_HOSTS; ++i) {
        if (!store->hosts[i].used) {
            continue;
        }
        if (crypto_verify32(store->hosts[i].pubkey, host_pub) == 0) {
            pthread_mutex_unlock(&store->mu);
            return UD_OK;
        }
        if (strcmp(store->hosts[i].label, clean_label) == 0) {
            /* Never silently overwrite a conflicting public key for an existing host label */
            pthread_mutex_unlock(&store->mu);
            return UD_ERR_CONFLICT;
        }
    }

    /* 2. Find free slot (max 8 paired hosts; never silently evict) */
    size_t free_idx = UD_TOFU_MAX_HOSTS;
    for (size_t i = 0; i < UD_TOFU_MAX_HOSTS; ++i) {
        if (!store->hosts[i].used) {
            free_idx = i;
            break;
        }
    }
    if (free_idx >= UD_TOFU_MAX_HOSTS) {
        pthread_mutex_unlock(&store->mu);
        return UD_ERR_FULL;
    }

    memcpy(store->hosts[free_idx].pubkey, host_pub, UD_NOISE_KEY_LEN);
    ud_strlcpy(store->hosts[free_idx].label, clean_label, sizeof(store->hosts[free_idx].label));
    store->hosts[free_idx].paired_at_ms = ud_wall_ms();
    store->hosts[free_idx].used = true;
    store->host_count++;

    ud_status_t st = tofu_save_locked(store);
    if (st != UD_OK) {
        crypto_wipe(&store->hosts[free_idx], sizeof(store->hosts[free_idx]));
        store->host_count--;
    }
    pthread_mutex_unlock(&store->mu);
    return st;
}

bool ud_tofu_is_authorized(const ud_tofu_store_t *store,
                           const uint8_t host_pub[UD_NOISE_KEY_LEN])
{
    if (store == NULL || !store->initialized || host_pub == NULL) {
        return false;
    }
    if (is_all_zero_32(host_pub)) {
        return false;
    }
    /* Constant-time scan over all 8 slots */
    ud_tofu_store_t *mut = (ud_tofu_store_t *)store;
    pthread_mutex_lock(&mut->mu);
    int matched = 0;
    for (size_t i = 0; i < UD_TOFU_MAX_HOSTS; ++i) {
        if (store->hosts[i].used) {
            if (crypto_verify32(store->hosts[i].pubkey, host_pub) == 0) {
                matched = 1;
            }
        }
    }
    pthread_mutex_unlock(&mut->mu);
    return matched != 0;
}

ud_status_t ud_tofu_revoke_host(ud_tofu_store_t *store,
                                const uint8_t host_pub[UD_NOISE_KEY_LEN])
{
    if (store == NULL || !store->initialized || host_pub == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (is_all_zero_32(host_pub)) {
        return UD_ERR_CRYPTO;
    }
    pthread_mutex_lock(&store->mu);
    for (size_t i = 0; i < UD_TOFU_MAX_HOSTS; ++i) {
        if (store->hosts[i].used && crypto_verify32(store->hosts[i].pubkey, host_pub) == 0) {
            ud_tofu_entry_t backup = store->hosts[i];
            crypto_wipe(&store->hosts[i], sizeof(store->hosts[i]));
            store->host_count--;
            ud_status_t st = tofu_save_locked(store);
            if (st != UD_OK) {
                store->hosts[i] = backup;
                store->host_count++;
            }
            crypto_wipe(&backup, sizeof(backup));
            pthread_mutex_unlock(&store->mu);
            return st;
        }
    }
    pthread_mutex_unlock(&store->mu);
    return UD_ERR_NOT_FOUND;
}

ud_status_t ud_tofu_rotate_host(ud_tofu_store_t *store,
                                const uint8_t old_pub[UD_NOISE_KEY_LEN],
                                const uint8_t new_pub[UD_NOISE_KEY_LEN],
                                const char *label)
{
    if (store == NULL || !store->initialized || old_pub == NULL || new_pub == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (is_all_zero_32(old_pub) || is_all_zero_32(new_pub)) {
        return UD_ERR_CRYPTO;
    }
    pthread_mutex_lock(&store->mu);
    size_t target_idx = UD_TOFU_MAX_HOSTS;
    for (size_t i = 0; i < UD_TOFU_MAX_HOSTS; ++i) {
        if (store->hosts[i].used && crypto_verify32(store->hosts[i].pubkey, old_pub) == 0) {
            target_idx = i;
            break;
        }
    }
    if (target_idx >= UD_TOFU_MAX_HOSTS) {
        pthread_mutex_unlock(&store->mu);
        return UD_ERR_NOT_FOUND;
    }

    char next_label[40];
    if (label != NULL && label[0] != '\0') {
        sanitize_label(label, next_label);
    } else {
        ud_strlcpy(next_label, store->hosts[target_idx].label, sizeof(next_label));
    }

    /* Reject rotating to a pubkey or label already occupied by another slot */
    for (size_t j = 0; j < UD_TOFU_MAX_HOSTS; ++j) {
        if (j == target_idx || !store->hosts[j].used) {
            continue;
        }
        if (crypto_verify32(store->hosts[j].pubkey, new_pub) == 0 ||
            strcmp(store->hosts[j].label, next_label) == 0) {
            pthread_mutex_unlock(&store->mu);
            return UD_ERR_CONFLICT;
        }
    }

    ud_tofu_entry_t backup = store->hosts[target_idx];
    memcpy(store->hosts[target_idx].pubkey, new_pub, UD_NOISE_KEY_LEN);
    ud_strlcpy(store->hosts[target_idx].label, next_label, sizeof(store->hosts[target_idx].label));
    store->hosts[target_idx].paired_at_ms = ud_wall_ms();
    ud_status_t st = tofu_save_locked(store);
    if (st != UD_OK) {
        store->hosts[target_idx] = backup;
    }
    crypto_wipe(&backup, sizeof(backup));
    pthread_mutex_unlock(&store->mu);
    return st;
}

ud_status_t ud_tofu_save(ud_tofu_store_t *store)
{
    if (store == NULL || !store->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&store->mu);
    ud_status_t st = tofu_save_locked(store);
    pthread_mutex_unlock(&store->mu);
    return st;
}

ud_status_t ud_tofu_load(ud_tofu_store_t *store)
{
    if (store == NULL || !store->initialized) {
        return UD_ERR_INVALID_ARG;
    }
    pthread_mutex_lock(&store->mu);
    ud_status_t st = tofu_load_locked(store);
    pthread_mutex_unlock(&store->mu);
    return st;
}

ud_status_t ud_tofu_get_device_pubkey(const ud_tofu_store_t *store,
                                      uint8_t out_pub[UD_NOISE_KEY_LEN])
{
    if (store == NULL || !store->initialized || out_pub == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_tofu_store_t *mut = (ud_tofu_store_t *)store;
    pthread_mutex_lock(&mut->mu);
    if (!store->initialized) {
        pthread_mutex_unlock(&mut->mu);
        return UD_ERR_INVALID_ARG;
    }
    memcpy(out_pub, store->device_static_pub, UD_NOISE_KEY_LEN);
    pthread_mutex_unlock(&mut->mu);
    return UD_OK;
}

ud_status_t ud_tofu_get_device_privkey(const ud_tofu_store_t *store,
                                       uint8_t out_priv[UD_NOISE_KEY_LEN])
{
    if (store == NULL || !store->initialized || out_priv == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    ud_tofu_store_t *mut = (ud_tofu_store_t *)store;
    pthread_mutex_lock(&mut->mu);
    if (!store->initialized) {
        pthread_mutex_unlock(&mut->mu);
        return UD_ERR_INVALID_ARG;
    }
    memcpy(out_priv, store->device_static_priv, UD_NOISE_KEY_LEN);
    pthread_mutex_unlock(&mut->mu);
    return UD_OK;
}
