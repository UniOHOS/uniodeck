#define _GNU_SOURCE
#include "capture_2a.h"
#include "monocypher.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void reap_killed_child(pid_t pid)
{
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
}

ud_status_t ud_input_2a_exec_safe_cancelable(const char *bin_path,
                                             char *const argv[],
                                             int timeout_ms,
                                             ud_cancel_check_fn should_cancel,
                                             void *cancel_ctx)
{
    if (bin_path == NULL || argv == NULL || argv[0] == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (access(bin_path, X_OK) != 0) {
        return UD_ERR_UNSUPPORTED;
    }
    if (should_cancel != NULL && should_cancel(cancel_ctx)) {
        return UD_ERR_TIMEOUT;
    }

    pid_t pid = fork();
    if (pid < 0) {
        return UD_ERR_IO;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) {
                close(dn);
            }
        }
        char env_path[] = "PATH=/system/bin:/vendor/bin:/usr/bin:/bin";
        char *const envp[] = {env_path, NULL};
        execve(bin_path, argv, envp);
        _exit(127);
    }
    (void)setpgid(pid, pid);

    uint64_t deadline = ud_monotonic_us() +
                        (uint64_t)(timeout_ms > 0 ? timeout_ms : 2000) * 1000ULL;
    for (;;) {
        int status = 0;
        pid_t rc = waitpid(pid, &status, WNOHANG);
        if (rc == pid) {
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
                return UD_OK;
            }
            return UD_ERR_IO;
        }
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return UD_ERR_IO;
        }
        if ((should_cancel != NULL && should_cancel(cancel_ctx)) ||
            ud_monotonic_us() >= deadline) {
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
            reap_killed_child(pid);
            return UD_ERR_TIMEOUT;
        }
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 5000000L; /* 5 ms */
        (void)nanosleep(&ts, NULL);
    }
}

ud_status_t ud_input_2a_exec_safe(const char *bin_path,
                                  char *const argv[],
                                  int timeout_ms)
{
    return ud_input_2a_exec_safe_cancelable(bin_path, argv, timeout_ms, NULL, NULL);
}

ud_status_t ud_input_2a_exec_capture(const char *bin_path,
                                     char *const argv[],
                                     int timeout_ms,
                                     bool keep_tail,
                                     char *out_buf,
                                     size_t out_cap,
                                     size_t *out_len)
{
    if (bin_path == NULL || argv == NULL || argv[0] == NULL ||
        out_buf == NULL || out_cap == 0u || out_len == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    out_buf[0] = '\0';
    *out_len = 0u;

    if (access(bin_path, X_OK) != 0) {
        return UD_ERR_UNSUPPORTED;
    }

    size_t data_cap = out_cap - 1u;
    uint8_t *ring = NULL;
    if (keep_tail && data_cap > 0u) {
        ring = (uint8_t *)malloc(data_cap);
        if (ring == NULL) {
            return UD_ERR_IO;
        }
    }

    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        free(ring);
        return UD_ERR_IO;
    }

    int rflags = fcntl(pfd[0], F_GETFL, 0);
    if (rflags >= 0) {
        (void)fcntl(pfd[0], F_SETFL, rflags | O_NONBLOCK);
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        free(ring);
        return UD_ERR_IO;
    }
    if (pid == 0) {
        close(pfd[0]);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) {
                close(dn);
            }
        }
        (void)dup2(pfd[1], STDOUT_FILENO);
        if (pfd[1] > STDERR_FILENO) {
            close(pfd[1]);
        }
        char env_path[] = "PATH=/system/bin:/vendor/bin";
        char *const envp[] = {env_path, NULL};
        execve(bin_path, argv, envp);
        _exit(127);
    }

    close(pfd[1]);
    pfd[1] = -1;

    uint64_t deadline = ud_monotonic_us() +
                        (uint64_t)(timeout_ms > 0 ? timeout_ms : 1500) * 1000ULL;
    size_t stored = 0u;
    size_t ring_pos = 0u;
    size_t ring_total = 0u;
    bool timed_out = false;
    uint8_t chunk[4096];

    while (pfd[0] >= 0) {
        uint64_t now = ud_monotonic_us();
        if (now >= deadline) {
            timed_out = true;
            break;
        }
        struct pollfd fds;
        fds.fd = pfd[0];
        fds.events = POLLIN;
        fds.revents = 0;
        int wait_ms = ud_poll_remaining_ms(deadline, now);
        int prc = poll(&fds, 1, wait_ms);
        if (prc == 0) {
            timed_out = true;
            break;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if ((fds.revents & POLLNVAL) != 0) {
            close(pfd[0]);
            pfd[0] = -1;
            break;
        }
        if ((fds.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (;;) {
                ssize_t n = read(pfd[0], chunk, sizeof(chunk));
                if (n > 0) {
                    size_t un = (size_t)n;
                    if (keep_tail && ring != NULL && data_cap > 0u) {
                        if (un >= data_cap) {
                            memcpy(ring, chunk + (un - data_cap), data_cap);
                            ring_pos = 0u;
                        } else {
                            size_t first = data_cap - ring_pos;
                            if (un <= first) {
                                memcpy(ring + ring_pos, chunk, un);
                                ring_pos = (ring_pos + un) % data_cap;
                            } else {
                                memcpy(ring + ring_pos, chunk, first);
                                memcpy(ring, chunk + first, un - first);
                                ring_pos = un - first;
                            }
                        }
                        ring_total += un;
                    } else if (!keep_tail && stored < data_cap) {
                        size_t avail = data_cap - stored;
                        size_t take = (un < avail) ? un : avail;
                        memcpy(out_buf + stored, chunk, take);
                        stored += take;
                    }
                    if (ud_monotonic_us() >= deadline) {
                        timed_out = true;
                        break;
                    }
                    continue;
                }
                if (n == 0) {
                    close(pfd[0]);
                    pfd[0] = -1;
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                close(pfd[0]);
                pfd[0] = -1;
                break;
            }
            if (timed_out) {
                break;
            }
        }
    }

    crypto_wipe(chunk, sizeof(chunk));

    if (pfd[0] >= 0) {
        close(pfd[0]);
        pfd[0] = -1;
    }

    if (timed_out) {
        (void)kill(pid, SIGKILL);
        reap_killed_child(pid);
        if (ring != NULL) {
            crypto_wipe(ring, data_cap);
            free(ring);
        }
        out_buf[0] = '\0';
        *out_len = 0u;
        return UD_ERR_TIMEOUT;
    }

    int status = 0;
    ud_status_t rc = UD_ERR_IO;
    for (;;) {
        pid_t wrc = waitpid(pid, &status, WNOHANG);
        if (wrc == pid) {
            rc = (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? UD_OK : UD_ERR_IO;
            break;
        }
        if (wrc < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = UD_ERR_IO;
            break;
        }
        if (ud_monotonic_us() >= deadline) {
            (void)kill(pid, SIGKILL);
            reap_killed_child(pid);
            rc = UD_ERR_TIMEOUT;
            break;
        }
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 5000000L; /* 5 ms */
        (void)nanosleep(&ts, NULL);
    }

    if (keep_tail && ring != NULL && data_cap > 0u) {
        if (ring_total <= data_cap) {
            if (ring_total > 0u) {
                memcpy(out_buf, ring, ring_total);
            }
            stored = ring_total;
        } else {
            size_t tail_part = data_cap - ring_pos;
            if (tail_part > 0u) {
                memcpy(out_buf, ring + ring_pos, tail_part);
            }
            if (ring_pos > 0u) {
                memcpy(out_buf + tail_part, ring, ring_pos);
            }
            stored = data_cap;
        }
        crypto_wipe(ring, data_cap);
        free(ring);
    }

    out_buf[stored] = '\0';
    *out_len = stored;
    return rc;
}

int32_t ud_input_2a_map_keycode(int32_t keycode)
{
    switch (keycode) {
    case 102: return 1;    /* Linux KEY_HOME -> OHOS KEYCODE_HOME */
    case 158: return 2;    /* Linux KEY_BACK -> OHOS KEYCODE_BACK */
    case 114: return 17;   /* Linux KEY_VOLUMEDOWN -> OHOS KEYCODE_VOLUME_DOWN */
    case 115: return 16;   /* Linux KEY_VOLUMEUP -> OHOS KEYCODE_VOLUME_UP */
    case 116: return 18;   /* Linux KEY_POWER -> OHOS KEYCODE_POWER */
    case 139: return 2067; /* Linux KEY_MENU -> OHOS KEYCODE_MENU */
    case 580: return 2078; /* Linux KEY_APPSELECT -> OHOS KEYCODE_APPSELECT */
    case 103: return 2012; /* Linux KEY_UP -> OHOS KEYCODE_DPAD_UP */
    case 108: return 2013; /* Linux KEY_DOWN -> OHOS KEYCODE_DPAD_DOWN */
    case 105: return 2014; /* Linux KEY_LEFT -> OHOS KEYCODE_DPAD_LEFT */
    case 106: return 2015; /* Linux KEY_RIGHT -> OHOS KEYCODE_DPAD_RIGHT */
    case 111: return 2071; /* Linux KEY_DELETE -> OHOS KEYCODE_FORWARD_DEL */
    default:  return keycode;
    }
}

int32_t ud_input_ohos_to_linux_keycode(int32_t ohos_code)
{
    static const int32_t k_digit_codes[10] = {
        KEY_0, KEY_1, KEY_2, KEY_3, KEY_4, KEY_5, KEY_6, KEY_7, KEY_8, KEY_9
    };
    static const int32_t k_letter_codes[26] = {
        KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, KEY_F, KEY_G, KEY_H, KEY_I,
        KEY_J, KEY_K, KEY_L, KEY_M, KEY_N, KEY_O, KEY_P, KEY_Q, KEY_R,
        KEY_S, KEY_T, KEY_U, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z
    };

    if (ohos_code >= 2000 && ohos_code <= 2009) {
        return k_digit_codes[ohos_code - 2000];
    }
    if (ohos_code >= 2017 && ohos_code <= 2042) {
        return k_letter_codes[ohos_code - 2017];
    }

    switch (ohos_code) {
    case 1:    return KEY_HOME;
    case 2:    return KEY_BACK;
    case 16:   return KEY_VOLUMEUP;
    case 17:   return KEY_VOLUMEDOWN;
    case 18:   return KEY_POWER;
    case 2012: return KEY_UP;
    case 2013: return KEY_DOWN;
    case 2014: return KEY_LEFT;
    case 2015: return KEY_RIGHT;
    case 2043: return KEY_COMMA;
    case 2044: return KEY_DOT;
    case 2045: return KEY_LEFTALT;
    case 2046: return KEY_RIGHTALT;
    case 2047: return KEY_LEFTSHIFT;
    case 2048: return KEY_RIGHTSHIFT;
    case 2049: return KEY_TAB;
    case 2050: return KEY_SPACE;
    case 2054: return KEY_ENTER;
    case 2055: return KEY_BACKSPACE;
    case 2056: return KEY_GRAVE;
    case 2057: return KEY_MINUS;
    case 2058: return KEY_EQUAL;
    case 2059: return KEY_LEFTBRACE;
    case 2060: return KEY_RIGHTBRACE;
    case 2061: return KEY_BACKSLASH;
    case 2062: return KEY_SEMICOLON;
    case 2063: return KEY_APOSTROPHE;
    case 2064: return KEY_SLASH;
    case 2067: return KEY_MENU;
    case 2070: return KEY_ESC;
    case 2071: return KEY_DELETE;
    case 2072: return KEY_LEFTCTRL;
    case 2073: return KEY_RIGHTCTRL;
    case 2076: return KEY_LEFTMETA;
    case 2077: return KEY_RIGHTMETA;
    case 2078: return KEY_APPSELECT;
    default:   return -1;
    }
}

static const uint16_t k_uinput_registered_keys[] = {
    KEY_HOME, KEY_BACK, KEY_MENU, KEY_APPSELECT,
    KEY_VOLUMEUP, KEY_VOLUMEDOWN, KEY_POWER,
    KEY_ENTER, KEY_BACKSPACE, KEY_ESC, KEY_TAB, KEY_SPACE, KEY_DELETE,
    KEY_UP, KEY_DOWN, KEY_LEFT, KEY_RIGHT,
    KEY_0, KEY_1, KEY_2, KEY_3, KEY_4, KEY_5, KEY_6, KEY_7, KEY_8, KEY_9,
    KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, KEY_F, KEY_G, KEY_H, KEY_I,
    KEY_J, KEY_K, KEY_L, KEY_M, KEY_N, KEY_O, KEY_P, KEY_Q, KEY_R,
    KEY_S, KEY_T, KEY_U, KEY_V, KEY_W, KEY_X, KEY_Y, KEY_Z,
    KEY_COMMA, KEY_DOT, KEY_GRAVE, KEY_MINUS, KEY_EQUAL,
    KEY_LEFTBRACE, KEY_RIGHTBRACE, KEY_BACKSLASH,
    KEY_SEMICOLON, KEY_APOSTROPHE, KEY_SLASH,
    KEY_LEFTSHIFT, KEY_RIGHTSHIFT, KEY_LEFTCTRL, KEY_RIGHTCTRL,
    KEY_LEFTALT, KEY_RIGHTALT, KEY_LEFTMETA, KEY_RIGHTMETA
};

static int32_t clamp_i32(int32_t v, int32_t lo, int32_t hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static void sleep_us_uninterrupted(uint32_t us)
{
    if (us == 0u) {
        return;
    }
    struct timespec ts;
    ts.tv_sec = (time_t)(us / 1000000u);
    ts.tv_nsec = (long)(us % 1000000u) * 1000L;
    (void)nanosleep(&ts, NULL);
}

static ud_status_t write_ev_batch(int fd, const struct input_event *evs, size_t count)
{
    if (fd < 0 || evs == NULL || count == 0u) {
        return UD_ERR_INVALID_ARG;
    }
    const uint8_t *p = (const uint8_t *)evs;
    size_t total = count * sizeof(struct input_event);
    size_t sent = 0u;
    while (sent < total) {
        ssize_t n = write(fd, p + sent, total - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = {fd, POLLOUT, 0};
                if (poll(&pfd, 1, 50) <= 0) {
                    return UD_ERR_IO;
                }
                continue;
            }
            return UD_ERR_IO;
        }
        if (n == 0) {
            return UD_ERR_IO;
        }
        sent += (size_t)n;
    }
    return UD_OK;
}

static void push_ev(struct input_event *buf, size_t *cnt, size_t cap,
                    uint16_t type, uint16_t code, int32_t value)
{
    if (*cnt >= cap) {
        return;
    }
    struct input_event *e = &buf[(*cnt)++];
    memset(e, 0, sizeof(*e));
    e->type = type;
    e->code = code;
    e->value = value;
}

static bool test_bit_u8(const uint8_t *bits, unsigned bit)
{
    return (bits[bit / 8u] & (uint8_t)(1u << (bit % 8u))) != 0u;
}

static void probe_default_display_size_locked(ud_input_engine_t *eng)
{
    if (eng->logical_w >= 64u && eng->logical_h >= 64u) {
        return;
    }

    if (!eng->mock_fds_attached && strcmp(eng->uinput_path, "/dev/uinput") == 0) {
        /* 1. Try read-only framebuffer virtual_size sysfs */
        int fbfd = open("/sys/class/graphics/fb0/virtual_size", O_RDONLY | O_CLOEXEC);
        if (fbfd >= 0) {
            char buf[64];
            ssize_t r = read(fbfd, buf, sizeof(buf) - 1u);
            close(fbfd);
            if (r > 0) {
                buf[r] = '\0';
                unsigned int w = 0u, h = 0u;
                if (sscanf(buf, "%u,%u", &w, &h) == 2 &&
                    w >= 320u && w <= 8192u && h >= 320u && h <= 8192u) {
                    eng->logical_w = w;
                    eng->logical_h = h;
                    return;
                }
            }
        }

        /* 2. Try probing existing physical direct-touchscreen evdev nodes */
        for (unsigned int idx = 0u; idx < 16u; ++idx) {
            char evpath[32];
            (void)snprintf(evpath, sizeof(evpath), "/dev/input/event%u", idx);
            int efd = open(evpath, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (efd < 0) {
                continue;
            }
            char name[64];
            memset(name, 0, sizeof(name));
            if (ioctl(efd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0 &&
                strstr(name, "UnioDeck") != NULL) {
                close(efd);
                continue;
            }
            uint8_t props[(INPUT_PROP_MAX / 8u) + 2u];
            uint8_t absbits[(ABS_MAX / 8u) + 2u];
            memset(props, 0, sizeof(props));
            memset(absbits, 0, sizeof(absbits));
            if (ioctl(efd, EVIOCGPROP(sizeof(props)), props) >= 0 &&
                test_bit_u8(props, INPUT_PROP_DIRECT) &&
                ioctl(efd, EVIOCGBIT(EV_ABS, sizeof(absbits)), absbits) >= 0 &&
                test_bit_u8(absbits, ABS_MT_POSITION_X) &&
                test_bit_u8(absbits, ABS_MT_POSITION_Y)) {
                struct input_absinfo ax, ay;
                memset(&ax, 0, sizeof(ax));
                memset(&ay, 0, sizeof(ay));
                if (ioctl(efd, EVIOCGABS(ABS_MT_POSITION_X), &ax) == 0 &&
                    ioctl(efd, EVIOCGABS(ABS_MT_POSITION_Y), &ay) == 0) {
                    int64_t rw = (int64_t)ax.maximum - (int64_t)ax.minimum + 1;
                    int64_t rh = (int64_t)ay.maximum - (int64_t)ay.minimum + 1;
                    if (rw > 4096 && rh > 4096 && (rw % 10) == 0 && (rh % 10) == 0) {
                        rw /= 10;
                        rh /= 10;
                    }
                    if (rw >= 320 && rw <= 8192 && rh >= 320 && rh <= 8192) {
                        eng->logical_w = (uint32_t)rw;
                        eng->logical_h = (uint32_t)rh;
                        close(efd);
                        return;
                    }
                }
            }
            close(efd);
        }
    }

    eng->logical_w = 1080u;
    eng->logical_h = 2400u;
}

static bool setup_uinput_abs(int fd, uint16_t code, int32_t min_v, int32_t max_v)
{
    if (ioctl(fd, UI_SET_ABSBIT, (unsigned long)code) != 0) {
        return false;
    }
    struct uinput_abs_setup abs_s;
    memset(&abs_s, 0, sizeof(abs_s));
    abs_s.code = code;
    abs_s.absinfo.minimum = min_v;
    abs_s.absinfo.maximum = max_v;
    return ioctl(fd, UI_ABS_SETUP, &abs_s) == 0;
}

static bool ensure_touch_fd_locked(ud_input_engine_t *eng)
{
    if (eng->touch_fd >= 0) {
        return true;
    }
    if (eng->mock_fds_attached) {
        return false;
    }
    if (eng->uinput_probed && !eng->uinput_available) {
        return false;
    }
    if (eng->uinput_path[0] == '\0') {
        eng->uinput_probed = true;
        eng->uinput_available = false;
        return false;
    }

    probe_default_display_size_locked(eng);

    int fd = open(eng->uinput_path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        eng->uinput_probed = true;
        eng->uinput_available = false;
        return false;
    }

    bool ok = (ioctl(fd, UI_SET_EVBIT, EV_SYN) == 0) &&
              (ioctl(fd, UI_SET_EVBIT, EV_KEY) == 0) &&
              (ioctl(fd, UI_SET_KEYBIT, BTN_TOUCH) == 0) &&
              (ioctl(fd, UI_SET_KEYBIT, BTN_TOOL_FINGER) == 0) &&
              (ioctl(fd, UI_SET_EVBIT, EV_ABS) == 0) &&
              (ioctl(fd, UI_SET_PROPBIT, INPUT_PROP_DIRECT) == 0) &&
              setup_uinput_abs(fd, ABS_MT_SLOT, 0, (int32_t)(UD_INPUT_MAX_SLOTS - 1u)) &&
              setup_uinput_abs(fd, ABS_MT_TRACKING_ID, 0, 65535) &&
              setup_uinput_abs(fd, ABS_MT_POSITION_X, 0, (int32_t)(eng->logical_w - 1u)) &&
              setup_uinput_abs(fd, ABS_MT_POSITION_Y, 0, (int32_t)(eng->logical_h - 1u)) &&
              setup_uinput_abs(fd, ABS_MT_PRESSURE, 0, 1024) &&
              setup_uinput_abs(fd, ABS_MT_TOUCH_MAJOR, 0, 255);

    if (ok) {
        struct uinput_setup usetup;
        memset(&usetup, 0, sizeof(usetup));
        usetup.id.bustype = BUS_VIRTUAL;
        usetup.id.vendor = 0x0001u;
        usetup.id.product = 0x0001u;
        usetup.id.version = 1u;
        ud_strlcpy(usetup.name, "UnioDeck Virtual Touch", sizeof(usetup.name));
        ok = (ioctl(fd, UI_DEV_SETUP, &usetup) == 0) &&
             (ioctl(fd, UI_DEV_CREATE) == 0);
    }

    if (!ok) {
        close(fd);
        eng->uinput_probed = true;
        eng->uinput_available = false;
        return false;
    }

    eng->touch_fd = fd;
    eng->touch_created = true;
    eng->created_w = eng->logical_w;
    eng->created_h = eng->logical_h;
    eng->uinput_probed = true;
    eng->uinput_available = true;
    /* Give input manager brief settling time to attach to new evdev node */
    sleep_us_uninterrupted(40000u);
    return true;
}

static bool ensure_kbd_fd_locked(ud_input_engine_t *eng)
{
    if (eng->kbd_fd >= 0) {
        return true;
    }
    if (eng->mock_fds_attached) {
        return false;
    }
    if (eng->uinput_probed && !eng->uinput_available) {
        return false;
    }
    if (eng->uinput_path[0] == '\0') {
        eng->uinput_probed = true;
        eng->uinput_available = false;
        return false;
    }

    int fd = open(eng->uinput_path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        eng->uinput_probed = true;
        eng->uinput_available = false;
        return false;
    }

    bool ok = (ioctl(fd, UI_SET_EVBIT, EV_SYN) == 0) &&
              (ioctl(fd, UI_SET_EVBIT, EV_KEY) == 0);
    for (size_t i = 0u; ok && i < sizeof(k_uinput_registered_keys) / sizeof(k_uinput_registered_keys[0]); ++i) {
        if (ioctl(fd, UI_SET_KEYBIT, (unsigned long)k_uinput_registered_keys[i]) != 0) {
            ok = false;
        }
    }

    if (ok) {
        struct uinput_setup usetup;
        memset(&usetup, 0, sizeof(usetup));
        usetup.id.bustype = BUS_VIRTUAL;
        usetup.id.vendor = 0x0001u;
        usetup.id.product = 0x0002u;
        usetup.id.version = 1u;
        ud_strlcpy(usetup.name, "UnioDeck Virtual Keys", sizeof(usetup.name));
        ok = (ioctl(fd, UI_DEV_SETUP, &usetup) == 0) &&
             (ioctl(fd, UI_DEV_CREATE) == 0);
    }

    if (!ok) {
        close(fd);
        eng->uinput_probed = true;
        eng->uinput_available = false;
        return false;
    }

    eng->kbd_fd = fd;
    eng->kbd_created = true;
    eng->uinput_probed = true;
    eng->uinput_available = true;
    sleep_us_uninterrupted(40000u);
    return true;
}

static ud_status_t exec_cli_uinput(const ud_input_engine_t *eng, char *const argv[])
{
    static const char k_bin[] = "/system/bin/uinput";
    if (eng != NULL && eng->opt_exec_fn != NULL) {
        return eng->opt_exec_fn(k_bin, argv, eng->opt_exec_ctx);
    }
    return ud_input_2a_exec_safe(k_bin, argv, 2000);
}

static ud_status_t cli_key_tap(const ud_input_engine_t *eng, int32_t ohos_key)
{
    char bin[] = "/system/bin/uinput";
    char flag_k[] = "-K";
    char flag_d[] = "-d";
    char flag_u[] = "-u";
    char key_str[24];
    (void)snprintf(key_str, sizeof(key_str), "%d", ohos_key);
    char *argv[] = {bin, flag_k, flag_d, key_str, flag_u, key_str, NULL};
    return exec_cli_uinput(eng, argv);
}

static void compute_scroll_endpoints(const ud_input_engine_t *eng,
                                     const ud_input_event_t *ev,
                                     int32_t *out_x,
                                     int32_t *out_y0,
                                     int32_t *out_y1)
{
    int32_t max_x = (eng->logical_w > 1u) ? (int32_t)(eng->logical_w - 1u) : 1079;
    int32_t max_y = (eng->logical_h > 1u) ? (int32_t)(eng->logical_h - 1u) : 2399;

    int32_t x0 = (ev->x_or_keycode > 0 || ev->y_or_scancode > 0)
                     ? clamp_i32(ev->x_or_keycode, 0, max_x)
                     : (max_x / 2);
    int32_t y0 = (ev->x_or_keycode > 0 || ev->y_or_scancode > 0)
                     ? clamp_i32(ev->y_or_scancode, 0, max_y)
                     : (max_y / 2);

    int64_t abs_dy = (ev->delta_y < 0) ? -(int64_t)ev->delta_y : (int64_t)ev->delta_y;
    int64_t mag = abs_dy * 3;
    if (mag < 180) {
        mag = 180;
    }
    int64_t max_mag = (int64_t)(max_y + 1) / 3;
    if (max_mag < 180) {
        max_mag = 180;
    }
    if (mag > max_mag) {
        mag = max_mag;
    }

    /* Positive wheel delta_y scrolls content down -> finger swipes upward (smaller y) */
    int32_t dir = (ev->delta_y > 0) ? -1 : 1;
    int32_t y1 = clamp_i32(y0 + dir * (int32_t)mag, 0, max_y);
    int32_t travel = (y1 > y0) ? (y1 - y0) : (y0 - y1);
    if (travel < 60 && max_y >= 200) {
        y0 = (dir < 0) ? clamp_i32(max_y / 2 + (int32_t)(mag / 2), 0, max_y)
                       : clamp_i32(max_y / 2 - (int32_t)(mag / 2), 0, max_y);
        y1 = clamp_i32(y0 + dir * (int32_t)mag, 0, max_y);
    }

    *out_x = x0;
    *out_y0 = y0;
    *out_y1 = y1;
}

static ud_status_t uinput_abort_all_locked(ud_input_engine_t *eng)
{
    if (eng->touch_fd < 0 || eng->active_mask == 0u) {
        for (size_t i = 0u; i < UD_INPUT_MAX_SLOTS; ++i) {
            eng->slots[i].active = false;
            eng->slots[i].tracking_id = -1;
        }
        eng->active_mask = 0u;
        return UD_OK;
    }

    struct input_event evs[UD_INPUT_MAX_SLOTS * 2u + 4u];
    size_t cnt = 0u;
    for (size_t s = 0u; s < UD_INPUT_MAX_SLOTS; ++s) {
        if (eng->slots[s].active) {
            eng->slots[s].active = false;
            eng->slots[s].tracking_id = -1;
            push_ev(evs, &cnt, sizeof(evs) / sizeof(evs[0]), EV_ABS, ABS_MT_SLOT, (int32_t)s);
            push_ev(evs, &cnt, sizeof(evs) / sizeof(evs[0]), EV_ABS, ABS_MT_TRACKING_ID, -1);
        }
    }
    eng->active_mask = 0u;
    push_ev(evs, &cnt, sizeof(evs) / sizeof(evs[0]), EV_KEY, BTN_TOUCH, 0);
    push_ev(evs, &cnt, sizeof(evs) / sizeof(evs[0]), EV_KEY, BTN_TOOL_FINGER, 0);
    push_ev(evs, &cnt, sizeof(evs) / sizeof(evs[0]), EV_SYN, SYN_REPORT, 0);
    return write_ev_batch(eng->touch_fd, evs, cnt);
}

static ud_status_t uinput_release_modifiers_locked(ud_input_engine_t *eng)
{
    if (eng->kbd_fd < 0 || eng->held_modifiers == 0u) {
        eng->held_modifiers = 0u;
        return UD_OK;
    }
    struct input_event evs[6];
    size_t cnt = 0u;
    if ((eng->held_modifiers & 0x01u) != 0u) {
        push_ev(evs, &cnt, 6u, EV_KEY, KEY_LEFTSHIFT, 0);
    }
    if ((eng->held_modifiers & 0x02u) != 0u) {
        push_ev(evs, &cnt, 6u, EV_KEY, KEY_LEFTCTRL, 0);
    }
    if ((eng->held_modifiers & 0x04u) != 0u) {
        push_ev(evs, &cnt, 6u, EV_KEY, KEY_LEFTALT, 0);
    }
    if ((eng->held_modifiers & 0x08u) != 0u) {
        push_ev(evs, &cnt, 6u, EV_KEY, KEY_LEFTMETA, 0);
    }
    eng->held_modifiers = 0u;
    if (cnt == 0u) {
        return UD_OK;
    }
    push_ev(evs, &cnt, 6u, EV_SYN, SYN_REPORT, 0);
    return write_ev_batch(eng->kbd_fd, evs, cnt);
}

static ud_status_t uinput_dispatch_touch_locked(ud_input_engine_t *eng,
                                                const ud_input_event_t *ev)
{
    int32_t max_x = (eng->logical_w > 1u) ? (int32_t)(eng->logical_w - 1u) : 1079;
    int32_t max_y = (eng->logical_h > 1u) ? (int32_t)(eng->logical_h - 1u) : 2399;
    int32_t x = clamp_i32(ev->x_or_keycode, 0, max_x);
    int32_t y = clamp_i32(ev->y_or_scancode, 0, max_y);
    int32_t pressure = (ev->pressure_or_delta_x > 0)
                           ? clamp_i32(ev->pressure_or_delta_x, 1, 1024)
                           : 512;
    uint16_t slot = ev->pointer_or_slot;

    struct input_event evs[12];
    size_t cnt = 0u;

    switch (ev->event_kind) {
    case UD_INPUT_TOUCH_DOWN: {
        bool was_empty = (eng->active_mask == 0u);
        if (!eng->slots[slot].active) {
            int32_t tid = eng->next_tracking_id + 1;
            if (tid <= 0 || tid > 65535) {
                tid = 1;
            }
            eng->next_tracking_id = tid;
            eng->slots[slot].active = true;
            eng->slots[slot].tracking_id = tid;
            eng->active_mask |= (uint16_t)(1u << slot);
        }
        eng->slots[slot].down_x = x;
        eng->slots[slot].down_y = y;
        eng->slots[slot].last_x = x;
        eng->slots[slot].last_y = y;

        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_SLOT, (int32_t)slot);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_TRACKING_ID, eng->slots[slot].tracking_id);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_POSITION_X, x);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_POSITION_Y, y);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_TOUCH_MAJOR, 16);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_PRESSURE, pressure);
        if (was_empty) {
            push_ev(evs, &cnt, 12u, EV_KEY, BTN_TOUCH, 1);
            push_ev(evs, &cnt, 12u, EV_KEY, BTN_TOOL_FINGER, 1);
        }
        push_ev(evs, &cnt, 12u, EV_SYN, SYN_REPORT, 0);
        return write_ev_batch(eng->touch_fd, evs, cnt);
    }
    case UD_INPUT_TOUCH_MOVE: {
        if (!eng->slots[slot].active) {
            return UD_OK;
        }
        eng->slots[slot].last_x = x;
        eng->slots[slot].last_y = y;
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_SLOT, (int32_t)slot);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_POSITION_X, x);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_POSITION_Y, y);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_TOUCH_MAJOR, 16);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_PRESSURE, pressure);
        push_ev(evs, &cnt, 12u, EV_SYN, SYN_REPORT, 0);
        return write_ev_batch(eng->touch_fd, evs, cnt);
    }
    case UD_INPUT_TOUCH_UP: {
        if (!eng->slots[slot].active) {
            return UD_OK;
        }
        eng->slots[slot].active = false;
        eng->slots[slot].tracking_id = -1;
        eng->active_mask &= (uint16_t)~(1u << slot);

        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_SLOT, (int32_t)slot);
        push_ev(evs, &cnt, 12u, EV_ABS, ABS_MT_TRACKING_ID, -1);
        if (eng->active_mask == 0u) {
            push_ev(evs, &cnt, 12u, EV_KEY, BTN_TOUCH, 0);
            push_ev(evs, &cnt, 12u, EV_KEY, BTN_TOOL_FINGER, 0);
        }
        push_ev(evs, &cnt, 12u, EV_SYN, SYN_REPORT, 0);
        return write_ev_batch(eng->touch_fd, evs, cnt);
    }
    case UD_INPUT_ABORT_ALL_TOUCH:
        return uinput_abort_all_locked(eng);
    case UD_INPUT_SCROLL: {
        if (ev->delta_y == 0) {
            return UD_OK;
        }
        int32_t sx = 0, sy0 = 0, sy1 = 0;
        compute_scroll_endpoints(eng, ev, &sx, &sy0, &sy1);

        /* Pick an inactive slot so scroll does not clobber an active drag */
        uint16_t sslot = 0u;
        for (uint16_t cand = 0u; cand < UD_INPUT_MAX_SLOTS; ++cand) {
            if (!eng->slots[cand].active) {
                sslot = cand;
                break;
            }
        }
        ud_input_event_t step;
        memset(&step, 0, sizeof(step));
        step.display_id = ev->display_id;
        step.pointer_or_slot = sslot;
        step.x_or_keycode = sx;
        step.y_or_scancode = sy0;
        step.pressure_or_delta_x = 512;
        step.event_kind = UD_INPUT_TOUCH_DOWN;
        ud_status_t rc = uinput_dispatch_touch_locked(eng, &step);
        if (rc != UD_OK) {
            return rc;
        }

        const int steps = 6;
        for (int k = 1; k <= steps; ++k) {
            sleep_us_uninterrupted(eng->scroll_step_us);
            step.event_kind = UD_INPUT_TOUCH_MOVE;
            step.x_or_keycode = sx;
            step.y_or_scancode = sy0 + ((sy1 - sy0) * k) / steps;
            rc = uinput_dispatch_touch_locked(eng, &step);
            if (rc != UD_OK) {
                break;
            }
        }
        step.event_kind = UD_INPUT_TOUCH_UP;
        step.x_or_keycode = sx;
        step.y_or_scancode = sy1;
        ud_status_t urc = uinput_dispatch_touch_locked(eng, &step);
        return (rc != UD_OK) ? rc : urc;
    }
    default:
        return UD_ERR_PROTOCOL;
    }
}

static ud_status_t uinput_dispatch_key_locked(ud_input_engine_t *eng,
                                              const ud_input_event_t *ev)
{
    int32_t ohos = ud_input_2a_map_keycode(ev->x_or_keycode);
    int32_t linux_code = ud_input_ohos_to_linux_keycode(ohos);
    if (linux_code < 0) {
        /* Unknown keycode: fall back automatically to single-process CLI */
        if (ev->event_kind == UD_INPUT_KEY_DOWN) {
            return cli_key_tap(eng, ohos);
        }
        return UD_OK;
    }

    struct input_event evs[8];
    size_t cnt = 0u;
    if (ev->event_kind == UD_INPUT_KEY_DOWN) {
        uint32_t add_mods = ev->modifiers & ~eng->held_modifiers;
        if ((add_mods & 0x01u) != 0u) {
            push_ev(evs, &cnt, 8u, EV_KEY, KEY_LEFTSHIFT, 1);
        }
        if ((add_mods & 0x02u) != 0u) {
            push_ev(evs, &cnt, 8u, EV_KEY, KEY_LEFTCTRL, 1);
        }
        if ((add_mods & 0x04u) != 0u) {
            push_ev(evs, &cnt, 8u, EV_KEY, KEY_LEFTALT, 1);
        }
        if ((add_mods & 0x08u) != 0u) {
            push_ev(evs, &cnt, 8u, EV_KEY, KEY_LEFTMETA, 1);
        }
        eng->held_modifiers |= ev->modifiers;
        push_ev(evs, &cnt, 8u, EV_KEY, (uint16_t)linux_code, 1);
        push_ev(evs, &cnt, 8u, EV_SYN, SYN_REPORT, 0);
        return write_ev_batch(eng->kbd_fd, evs, cnt);
    }

    /* UD_INPUT_KEY_UP */
    push_ev(evs, &cnt, 8u, EV_KEY, (uint16_t)linux_code, 0);
    if (eng->held_modifiers != 0u) {
        if ((eng->held_modifiers & 0x01u) != 0u) {
            push_ev(evs, &cnt, 8u, EV_KEY, KEY_LEFTSHIFT, 0);
        }
        if ((eng->held_modifiers & 0x02u) != 0u) {
            push_ev(evs, &cnt, 8u, EV_KEY, KEY_LEFTCTRL, 0);
        }
        if ((eng->held_modifiers & 0x04u) != 0u) {
            push_ev(evs, &cnt, 8u, EV_KEY, KEY_LEFTALT, 0);
        }
        if ((eng->held_modifiers & 0x08u) != 0u) {
            push_ev(evs, &cnt, 8u, EV_KEY, KEY_LEFTMETA, 0);
        }
        eng->held_modifiers = 0u;
    }
    push_ev(evs, &cnt, 8u, EV_SYN, SYN_REPORT, 0);
    return write_ev_batch(eng->kbd_fd, evs, cnt);
}

static ud_status_t cli_dispatch_gesture_locked(ud_input_engine_t *eng,
                                               const ud_input_event_t *ev,
                                               uint64_t now_us)
{
    uint16_t slot = ev->pointer_or_slot;
    switch (ev->event_kind) {
    case UD_INPUT_TOUCH_DOWN: {
        int32_t x = (ev->x_or_keycode > 0) ? ev->x_or_keycode : 0;
        int32_t y = (ev->y_or_scancode > 0) ? ev->y_or_scancode : 0;
        eng->slots[slot].active = true;
        eng->slots[slot].down_x = x;
        eng->slots[slot].down_y = y;
        eng->slots[slot].last_x = x;
        eng->slots[slot].last_y = y;
        eng->slots[slot].down_us = now_us;
        eng->slots[slot].max_dist_sq = 0u;
        eng->active_mask |= (uint16_t)(1u << slot);
        return UD_OK;
    }
    case UD_INPUT_TOUCH_MOVE: {
        if (!eng->slots[slot].active) {
            return UD_OK;
        }
        int32_t x = (ev->x_or_keycode > 0) ? ev->x_or_keycode : 0;
        int32_t y = (ev->y_or_scancode > 0) ? ev->y_or_scancode : 0;
        eng->slots[slot].last_x = x;
        eng->slots[slot].last_y = y;
        int64_t dx = (int64_t)x - (int64_t)eng->slots[slot].down_x;
        int64_t dy = (int64_t)y - (int64_t)eng->slots[slot].down_y;
        uint64_t d2 = (uint64_t)(dx * dx + dy * dy);
        if (d2 > eng->slots[slot].max_dist_sq) {
            eng->slots[slot].max_dist_sq = d2;
        }
        return UD_OK;
    }
    case UD_INPUT_TOUCH_UP: {
        char bin[] = "/system/bin/uinput";
        char flag_t[] = "-T";
        int32_t end_x = (ev->x_or_keycode > 0) ? ev->x_or_keycode : 0;
        int32_t end_y = (ev->y_or_scancode > 0) ? ev->y_or_scancode : 0;

        if (!eng->slots[slot].active) {
            char flag_c[] = "-c";
            char sx[24], sy[24];
            (void)snprintf(sx, sizeof(sx), "%d", end_x);
            (void)snprintf(sy, sizeof(sy), "%d", end_y);
            char *argv[] = {bin, flag_t, flag_c, sx, sy, NULL};
            return exec_cli_uinput(eng, argv);
        }

        ud_input_slot_state_t s = eng->slots[slot];
        eng->slots[slot].active = false;
        eng->active_mask &= (uint16_t)~(1u << slot);

        int64_t dx = (int64_t)end_x - (int64_t)s.down_x;
        int64_t dy = (int64_t)end_y - (int64_t)s.down_y;
        uint64_t d2 = (uint64_t)(dx * dx + dy * dy);
        if (s.max_dist_sq > d2) {
            d2 = s.max_dist_sq;
        }
        uint64_t elapsed_ms = (now_us >= s.down_us) ? ((now_us - s.down_us) / 1000ULL) : 80ULL;
        uint32_t dur_ms = (elapsed_ms < 80ULL) ? 80u
                          : ((elapsed_ms > 1500ULL) ? 1500u : (uint32_t)elapsed_ms);

        char sx0[24], sy0[24], sx1[24], sy1[24], sdur[24];
        (void)snprintf(sx0, sizeof(sx0), "%d", s.down_x);
        (void)snprintf(sy0, sizeof(sy0), "%d", s.down_y);
        (void)snprintf(sx1, sizeof(sx1), "%d", end_x);
        (void)snprintf(sy1, sizeof(sy1), "%d", end_y);
        (void)snprintf(sdur, sizeof(sdur), "%u", dur_ms);

        if (d2 >= 18ULL * 18ULL) {
            char flag_m[] = "-m";
            char *argv[] = {bin, flag_t, flag_m, sx0, sy0, sx1, sy1, sdur, NULL};
            return exec_cli_uinput(eng, argv);
        }
        if (dur_ms >= 450u) {
            char flag_d[] = "-d";
            char flag_i[] = "-i";
            char flag_u[] = "-u";
            char *argv[] = {bin, flag_t, flag_d, sx0, sy0, flag_i, sdur, flag_u, sx1, sy1, NULL};
            return exec_cli_uinput(eng, argv);
        }
        char flag_c[] = "-c";
        char *argv[] = {bin, flag_t, flag_c, sx1, sy1, NULL};
        return exec_cli_uinput(eng, argv);
    }
    case UD_INPUT_ABORT_ALL_TOUCH: {
        for (size_t i = 0u; i < UD_INPUT_MAX_SLOTS; ++i) {
            eng->slots[i].active = false;
            eng->slots[i].tracking_id = -1;
        }
        eng->active_mask = 0u;
        return UD_OK;
    }
    case UD_INPUT_KEY_DOWN: {
        int32_t ohos = ud_input_2a_map_keycode(ev->x_or_keycode);
        return cli_key_tap(eng, ohos);
    }
    case UD_INPUT_KEY_UP:
        /* Single-process CLI already emitted press+release on KEY_DOWN */
        return UD_OK;
    case UD_INPUT_SCROLL: {
        if (ev->delta_y == 0) {
            return UD_OK;
        }
        int32_t sx = 0, sy0 = 0, sy1 = 0;
        compute_scroll_endpoints(eng, ev, &sx, &sy0, &sy1);
        char bin[] = "/system/bin/uinput";
        char flag_t[] = "-T";
        char flag_m[] = "-m";
        char dur[] = "180";
        char ax[24], ay0[24], ay1[24];
        (void)snprintf(ax, sizeof(ax), "%d", sx);
        (void)snprintf(ay0, sizeof(ay0), "%d", sy0);
        (void)snprintf(ay1, sizeof(ay1), "%d", sy1);
        char *argv[] = {bin, flag_t, flag_m, ax, ay0, ax, ay1, dur, NULL};
        return exec_cli_uinput(eng, argv);
    }
    default:
        return UD_ERR_PROTOCOL;
    }
}

ud_status_t ud_input_engine_init(ud_input_engine_t *eng,
                                 const char *opt_uinput_path,
                                 ud_input_exec_fn opt_exec_fn,
                                 void *opt_exec_ctx)
{
    if (eng == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    memset(eng, 0, sizeof(*eng));
    eng->touch_fd = -1;
    eng->kbd_fd = -1;
    eng->scroll_step_us = 15000u; /* 6 steps * 15 ms = 90 ms smooth scroll */
    eng->opt_exec_fn = opt_exec_fn;
    eng->opt_exec_ctx = opt_exec_ctx;
    for (size_t i = 0u; i < UD_INPUT_MAX_SLOTS; ++i) {
        eng->slots[i].tracking_id = -1;
    }

    if (opt_uinput_path != NULL) {
        ud_strlcpy(eng->uinput_path, opt_uinput_path, sizeof(eng->uinput_path));
    } else if (opt_exec_fn != NULL) {
        /* Custom exec callback without explicit uinput path -> deterministic CLI fallback */
        eng->uinput_path[0] = '\0';
    } else {
        const char *env_path = getenv("UNIODECK_UINPUT_PATH");
        if (env_path != NULL) {
            ud_strlcpy(eng->uinput_path, env_path, sizeof(eng->uinput_path));
        } else {
#ifdef UNIODECK_TESTING
            eng->uinput_path[0] = '\0';
#else
            ud_strlcpy(eng->uinput_path, "/dev/uinput", sizeof(eng->uinput_path));
#endif
        }
    }

    if (pthread_mutex_init(&eng->mu, NULL) != 0) {
        return UD_ERR_IO;
    }
    eng->mu_initialized = true;
    return UD_OK;
}

void ud_input_engine_destroy(ud_input_engine_t *eng)
{
    if (eng == NULL || !eng->mu_initialized) {
        return;
    }
    pthread_mutex_lock(&eng->mu);
    (void)uinput_abort_all_locked(eng);
    (void)uinput_release_modifiers_locked(eng);
    if (eng->touch_fd >= 0) {
        if (eng->touch_created && !eng->mock_fds_attached) {
            (void)ioctl(eng->touch_fd, UI_DEV_DESTROY);
        }
        close(eng->touch_fd);
        eng->touch_fd = -1;
        eng->touch_created = false;
    }
    if (eng->kbd_fd >= 0) {
        if (eng->kbd_created && !eng->mock_fds_attached) {
            (void)ioctl(eng->kbd_fd, UI_DEV_DESTROY);
        }
        close(eng->kbd_fd);
        eng->kbd_fd = -1;
        eng->kbd_created = false;
    }
    eng->mock_fds_attached = false;
    pthread_mutex_unlock(&eng->mu);
    pthread_mutex_destroy(&eng->mu);
    eng->mu_initialized = false;
}

void ud_input_engine_set_uinput_path(ud_input_engine_t *eng, const char *uinput_path)
{
    if (eng == NULL || !eng->mu_initialized) {
        return;
    }
    pthread_mutex_lock(&eng->mu);
    if (uinput_path == NULL) {
        eng->uinput_path[0] = '\0';
    } else {
        ud_strlcpy(eng->uinput_path, uinput_path, sizeof(eng->uinput_path));
    }
    eng->uinput_probed = false;
    eng->uinput_available = false;
    pthread_mutex_unlock(&eng->mu);
}

void ud_input_engine_set_exec_fn(ud_input_engine_t *eng,
                                 ud_input_exec_fn opt_exec_fn,
                                 void *opt_exec_ctx)
{
    if (eng == NULL || !eng->mu_initialized) {
        return;
    }
    pthread_mutex_lock(&eng->mu);
    eng->opt_exec_fn = opt_exec_fn;
    eng->opt_exec_ctx = opt_exec_ctx;
    pthread_mutex_unlock(&eng->mu);
}

void ud_input_engine_set_scroll_step_us(ud_input_engine_t *eng, uint32_t step_us)
{
    if (eng == NULL || !eng->mu_initialized) {
        return;
    }
    pthread_mutex_lock(&eng->mu);
    eng->scroll_step_us = step_us;
    pthread_mutex_unlock(&eng->mu);
}

void ud_input_engine_attach_mock_fds(ud_input_engine_t *eng,
                                     int touch_fd,
                                     int kbd_fd,
                                     uint32_t logical_w,
                                     uint32_t logical_h)
{
    if (eng == NULL || !eng->mu_initialized) {
        return;
    }
    pthread_mutex_lock(&eng->mu);
    if (eng->touch_fd >= 0) {
        if (eng->touch_created && !eng->mock_fds_attached) {
            (void)ioctl(eng->touch_fd, UI_DEV_DESTROY);
        }
        close(eng->touch_fd);
    }
    if (eng->kbd_fd >= 0) {
        if (eng->kbd_created && !eng->mock_fds_attached) {
            (void)ioctl(eng->kbd_fd, UI_DEV_DESTROY);
        }
        close(eng->kbd_fd);
    }
    eng->touch_fd = touch_fd;
    eng->kbd_fd = kbd_fd;
    eng->touch_created = false;
    eng->kbd_created = false;
    eng->mock_fds_attached = true;
    eng->uinput_probed = true;
    eng->uinput_available = (touch_fd >= 0 || kbd_fd >= 0);
    if (logical_w >= 64u && logical_h >= 64u) {
        eng->logical_w = logical_w;
        eng->logical_h = logical_h;
        eng->created_w = logical_w;
        eng->created_h = logical_h;
    }
    pthread_mutex_unlock(&eng->mu);
}

void ud_input_engine_set_display_size(ud_input_engine_t *eng,
                                      uint32_t logical_w,
                                      uint32_t logical_h)
{
    if (eng == NULL || !eng->mu_initialized ||
        logical_w < 64u || logical_h < 64u ||
        logical_w > 16384u || logical_h > 16384u) {
        return;
    }
    pthread_mutex_lock(&eng->mu);
    if (eng->logical_w == logical_w && eng->logical_h == logical_h) {
        pthread_mutex_unlock(&eng->mu);
        return;
    }
    eng->logical_w = logical_w;
    eng->logical_h = logical_h;

    /* Gracefully rebuild virtual touch device once when actual resolution differs */
    if (eng->touch_created && eng->touch_fd >= 0 && !eng->mock_fds_attached &&
        (eng->created_w != logical_w || eng->created_h != logical_h)) {
        (void)uinput_abort_all_locked(eng);
        (void)ioctl(eng->touch_fd, UI_DEV_DESTROY);
        close(eng->touch_fd);
        eng->touch_fd = -1;
        eng->touch_created = false;
        eng->created_w = 0u;
        eng->created_h = 0u;
        (void)ensure_touch_fd_locked(eng);
    }
    pthread_mutex_unlock(&eng->mu);
}

bool ud_input_engine_has_uinput(ud_input_engine_t *eng)
{
    if (eng == NULL || !eng->mu_initialized) {
        return false;
    }
    pthread_mutex_lock(&eng->mu);
    bool avail = false;
    if (eng->touch_fd >= 0) {
        avail = true;
    } else if (eng->mock_fds_attached) {
        avail = false;
    } else if (eng->uinput_probed) {
        avail = eng->uinput_available;
    } else if (eng->uinput_path[0] != '\0') {
        avail = (access(eng->uinput_path, W_OK) == 0);
    }
    pthread_mutex_unlock(&eng->mu);
    return avail;
}

ud_status_t ud_input_engine_dispatch(ud_input_engine_t *eng,
                                     const ud_input_event_t *ev,
                                     uint64_t now_us)
{
    if (eng == NULL || !eng->mu_initialized || ev == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (ev->event_kind < UD_INPUT_TOUCH_DOWN || ev->event_kind > UD_INPUT_ABORT_ALL_TOUCH) {
        return UD_ERR_PROTOCOL;
    }
    if (ev->display_id > 1u || ev->pointer_or_slot >= UD_INPUT_MAX_SLOTS ||
        (ev->modifiers & ~0x0Fu) != 0u) {
        return UD_ERR_PROTOCOL;
    }

    pthread_mutex_lock(&eng->mu);
    ud_status_t rc = UD_OK;

    if (ev->event_kind == UD_INPUT_KEY_DOWN || ev->event_kind == UD_INPUT_KEY_UP) {
        if (ensure_kbd_fd_locked(eng)) {
            rc = uinput_dispatch_key_locked(eng, ev);
        } else {
            rc = cli_dispatch_gesture_locked(eng, ev, now_us);
        }
    } else if (ev->event_kind == UD_INPUT_ABORT_ALL_TOUCH) {
        if (eng->touch_fd >= 0) {
            rc = uinput_abort_all_locked(eng);
        } else {
            rc = cli_dispatch_gesture_locked(eng, ev, now_us);
        }
    } else {
        if (ensure_touch_fd_locked(eng)) {
            rc = uinput_dispatch_touch_locked(eng, ev);
        } else {
            rc = cli_dispatch_gesture_locked(eng, ev, now_us);
        }
    }

    pthread_mutex_unlock(&eng->mu);
    return rc;
}

ud_status_t ud_input_engine_abort_all(ud_input_engine_t *eng, uint64_t now_us)
{
    ud_input_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.event_kind = UD_INPUT_ABORT_ALL_TOUCH;
    ev.display_id = 0u;
    return ud_input_engine_dispatch(eng, &ev, now_us);
}

ud_status_t ud_input_2a_dispatch(const ud_input_event_t *ev,
                                 ud_input_exec_fn opt_exec_fn,
                                 void *user_ctx)
{
    if (ev == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    if (ev->event_kind < UD_INPUT_TOUCH_DOWN || ev->event_kind > UD_INPUT_ABORT_ALL_TOUCH) {
        return UD_ERR_PROTOCOL;
    }
    if (ev->display_id > 1u || ev->pointer_or_slot >= UD_INPUT_MAX_SLOTS ||
        (ev->modifiers & ~0x0Fu) != 0u) {
        return UD_ERR_PROTOCOL;
    }

    char bin[] = "/system/bin/uinput";
    char arg_mode[4];
    char flag_c[] = "-c";
    char flag_d[] = "-d";
    char flag_u[] = "-u";
    char flag_m[] = "-m";
    char dur[] = "180";
    char arg_a[24];
    char arg_b[24];
    char arg_c[24];
    char arg_d[24];
    char *argv[10];
    size_t argc = 0u;

    argv[argc++] = bin;

    switch (ev->event_kind) {
    case UD_INPUT_TOUCH_DOWN:
        ud_strlcpy(arg_mode, "-T", sizeof(arg_mode));
        (void)snprintf(arg_a, sizeof(arg_a), "%d", ev->x_or_keycode > 0 ? ev->x_or_keycode : 0);
        (void)snprintf(arg_b, sizeof(arg_b), "%d", ev->y_or_scancode > 0 ? ev->y_or_scancode : 0);
        argv[argc++] = arg_mode;
        argv[argc++] = flag_c;
        argv[argc++] = arg_a;
        argv[argc++] = arg_b;
        break;
    case UD_INPUT_TOUCH_MOVE:
    case UD_INPUT_TOUCH_UP:
    case UD_INPUT_ABORT_ALL_TOUCH:
    case UD_INPUT_KEY_UP:
        /* Stateless single-event CLI never emits illegal 2-arg -T -m or orphan -K -u */
        return UD_OK;
    case UD_INPUT_KEY_DOWN:
        ud_strlcpy(arg_mode, "-K", sizeof(arg_mode));
        (void)snprintf(arg_a, sizeof(arg_a), "%d", ud_input_2a_map_keycode(ev->x_or_keycode));
        argv[argc++] = arg_mode;
        argv[argc++] = flag_d;
        argv[argc++] = arg_a;
        argv[argc++] = flag_u;
        argv[argc++] = arg_a;
        break;
    case UD_INPUT_SCROLL: {
        if (ev->delta_y == 0) {
            return UD_OK;
        }
        int32_t sx = (ev->x_or_keycode > 0) ? ev->x_or_keycode : 540;
        int32_t sy0 = (ev->y_or_scancode > 0) ? ev->y_or_scancode : 1200;
        int32_t mag = (ev->delta_y < 0 ? -ev->delta_y : ev->delta_y) * 3;
        if (mag < 180) {
            mag = 180;
        }
        if (mag > 800) {
            mag = 800;
        }
        int32_t sy1 = clamp_i32(sy0 + ((ev->delta_y > 0) ? -mag : mag), 0, 2399);
        ud_strlcpy(arg_mode, "-T", sizeof(arg_mode));
        (void)snprintf(arg_a, sizeof(arg_a), "%d", sx);
        (void)snprintf(arg_b, sizeof(arg_b), "%d", sy0);
        (void)snprintf(arg_c, sizeof(arg_c), "%d", sx);
        (void)snprintf(arg_d, sizeof(arg_d), "%d", sy1);
        argv[argc++] = arg_mode;
        argv[argc++] = flag_m;
        argv[argc++] = arg_a;
        argv[argc++] = arg_b;
        argv[argc++] = arg_c;
        argv[argc++] = arg_d;
        argv[argc++] = dur;
        break;
    }
    default:
        return UD_ERR_PROTOCOL;
    }
    argv[argc] = NULL;

    if (opt_exec_fn != NULL) {
        return opt_exec_fn(bin, argv, user_ctx);
    }
    return ud_input_2a_exec_safe(bin, argv, 2000);
}
