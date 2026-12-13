#define _GNU_SOURCE
#include "agent_config.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static pthread_once_t g_umask_once = PTHREAD_ONCE_INIT;

static void apply_umask_0077(void)
{
    (void)umask(0077);
}

void ud_uds_init_umask_0077(void)
{
    (void)pthread_once(&g_umask_once, apply_umask_0077);
}

void ud_uds_unlink_sock(const char *sock_path)
{
    if (sock_path == NULL || sock_path[0] == '\0' || sock_path[0] == '@') {
        return;
    }
    struct stat st;
    if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == geteuid()) {
        (void)unlink(sock_path);
    }
}

ud_status_t ud_uds_ensure_dir_0700(const char *dir_path)
{
    if (dir_path == NULL || dir_path[0] == '\0') {
        return UD_ERR_INVALID_ARG;
    }
    char cur[UD_MAX_PATH_SHORT];
    if (ud_strlcpy(cur, dir_path, sizeof(cur)) >= sizeof(cur)) {
        return UD_ERR_BOUNDS;
    }

    size_t len = strlen(cur);
    while (len > 1u && cur[len - 1u] == '/') {
        cur[len - 1u] = '\0';
        len--;
    }

    /* Apply restrictive 0077 umask once process-wide (zero concurrent umask toggling) */
    ud_uds_init_umask_0077();

    for (size_t i = 1u; i <= len; ++i) {
        if (cur[i] == '/' || cur[i] == '\0') {
            char saved = cur[i];
            cur[i] = '\0';
            if (mkdir(cur, 0700) != 0 && errno != EEXIST) {
                return UD_ERR_IO;
            }
            cur[i] = saved;
        }
    }

    int dfd = open(cur, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        return (errno == ELOOP || errno == ENOTDIR) ? UD_ERR_AUTH : UD_ERR_IO;
    }
    struct stat st;
    int frc = fstat(dfd, &st);
    close(dfd);
    if (frc != 0 || !S_ISDIR(st.st_mode)) {
        return UD_ERR_IO;
    }
    /* Verify target directory is owned by current euid and has zero group/other perms */
    if (st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
        return UD_ERR_AUTH;
    }
    return UD_OK;
}

ud_status_t ud_uds_listen_0600(const char *sock_path, int backlog, int *out_fd)
{
    if (sock_path == NULL || sock_path[0] == '\0' || out_fd == NULL || backlog <= 0) {
        return UD_ERR_INVALID_ARG;
    }
    *out_fd = -1;

    ud_uds_init_umask_0077();

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));

    /* Linux abstract Unix domain socket (`@name`) for HarmonyOS `hdc fport tcp:<p> localabstract:<name>`.
     * Matches OpenHarmony hdcd `LocalAbstractConnect` exact socklen: offsetof(sun_path) + 1 + strlen(name).
     * Accepted connections STILL enforce kernel `SO_PEERCRED` (`uid == 0 || uid == 2000`). */
    if (sock_path[0] == '@') {
        const char *name = sock_path + 1;
        size_t nlen = strlen(name);
        if (nlen == 0u || nlen >= sizeof(addr.sun_path) - 1u) {
            return UD_ERR_BOUNDS;
        }
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return UD_ERR_IO;
        }
        addr.sun_family = AF_UNIX;
        addr.sun_path[0] = '\0';
        memcpy(addr.sun_path + 1u, name, nlen);
        socklen_t addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + nlen);
        if (bind(fd, (const struct sockaddr *)&addr, addr_len) != 0) {
            close(fd);
            return UD_ERR_IO;
        }
        if (listen(fd, backlog) != 0) {
            close(fd);
            return UD_ERR_IO;
        }
        *out_fd = fd;
        return UD_OK;
    }

    size_t plen = strlen(sock_path);
    if (plen >= sizeof(addr.sun_path)) {
        return UD_ERR_BOUNDS;
    }

    /* Ensure parent directory exists with 0700 and owner check if path contains '/' */
    const char *slash = strrchr(sock_path, '/');
    if (slash != NULL && slash != sock_path) {
        size_t dlen = (size_t)(slash - sock_path);
        if (dlen >= UD_MAX_PATH_SHORT) {
            return UD_ERR_BOUNDS;
        }
        char dir_buf[UD_MAX_PATH_SHORT];
        memcpy(dir_buf, sock_path, dlen);
        dir_buf[dlen] = '\0';
        ud_status_t dst = ud_uds_ensure_dir_0700(dir_buf);
        if (dst != UD_OK) {
            return dst;
        }
    }

    /* Refuse to unlink anything that is not an owned Unix socket inode */
    struct stat existing;
    if (lstat(sock_path, &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode) || existing.st_uid != geteuid()) {
            return UD_ERR_AUTH;
        }
        if (unlink(sock_path) != 0 && errno != ENOENT) {
            return UD_ERR_IO;
        }
    } else if (errno != ENOENT) {
        return UD_ERR_IO;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return UD_ERR_IO;
    }

    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen + 1u);

    /* Socket inode inherits process-wide 0077 umask (zero chmod/fchmod, zero umask race) */
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return UD_ERR_IO;
    }

    struct stat bound_st;
    if (lstat(sock_path, &bound_st) != 0 ||
        !S_ISSOCK(bound_st.st_mode) ||
        bound_st.st_uid != geteuid() ||
        (bound_st.st_mode & 0077) != 0) {
        close(fd);
        ud_uds_unlink_sock(sock_path);
        return UD_ERR_AUTH;
    }

    if (listen(fd, backlog) != 0) {
        close(fd);
        ud_uds_unlink_sock(sock_path);
        return UD_ERR_IO;
    }

    *out_fd = fd;
    return UD_OK;
}

ud_status_t ud_uds_check_peercred(int client_fd,
                                  bool allow_caller_uid,
                                  uint32_t extra_uid,
                                  uint32_t *out_uid,
                                  int32_t *out_pid)
{
    if (client_fd < 0) {
        return UD_ERR_INVALID_ARG;
    }
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t len = (socklen_t)sizeof(cred);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 ||
        len != (socklen_t)sizeof(cred)) {
        return UD_ERR_AUTH;
    }

    if (out_uid != NULL) {
        *out_uid = (uint32_t)cred.uid;
    }
    if (out_pid != NULL) {
        *out_pid = (int32_t)cred.pid;
    }

    /* Production policy: root (0) or OHOS shell/hdc (2000) */
    if (cred.uid == 0u || cred.uid == 2000u) {
        return UD_OK;
    }

#ifdef UNIODECK_TESTING
    /* Host unit test builds ONLY: explicit flag or environment variable allows caller UID */
    bool env_allow = false;
    const char *env_val = getenv("UNIODECK_ALLOW_CALLER_UID");
    if (env_val != NULL && strcmp(env_val, "1") == 0) {
        env_allow = true;
    }

    if (allow_caller_uid || env_allow) {
        if ((uint32_t)cred.uid == (uint32_t)geteuid()) {
            return UD_OK;
        }
        if (extra_uid != 0u && (uint32_t)cred.uid == extra_uid) {
            return UD_OK;
        }
    }
#else
    (void)allow_caller_uid;
    (void)extra_uid;
#endif

    return UD_ERR_AUTH;
}

ud_status_t ud_uds_accept_verified(int listen_fd,
                                   bool allow_caller_uid,
                                   uint32_t extra_uid,
                                   int *out_client_fd,
                                   uint32_t *out_uid)
{
    if (listen_fd < 0 || out_client_fd == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    *out_client_fd = -1;

    int cfd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
    if (cfd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return UD_ERR_EMPTY;
        }
        return UD_ERR_IO;
    }

    ud_status_t st = ud_uds_check_peercred(cfd, allow_caller_uid, extra_uid, out_uid, NULL);
    if (st != UD_OK) {
        close(cfd);
        return st;
    }

    *out_client_fd = cfd;
    return UD_OK;
}
