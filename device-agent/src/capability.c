#define _GNU_SOURCE
#include "dev_tap_ingest.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static void add_cap_detail(uniodeck_proto_v1_CapabilityManifest *m,
                           const char *name,
                           bool available,
                           const char *reason)
{
    if (m->details_count >= 16u) {
        return;
    }
    uniodeck_proto_v1_CapabilityItem *it = &m->details[m->details_count++];
    ud_strlcpy(it->name, name, sizeof(it->name));
    it->available = available;
    ud_strlcpy(it->reason, reason, sizeof(it->reason));
}

static uniodeck_proto_v1_AvcMode probe_avc_mode(void)
{
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return uniodeck_proto_v1_AvcMode_AVC_MODE_PHASE1_LEDGER;
    }
    char ch = '0';
    ssize_t n = read(fd, &ch, 1u);
    close(fd);
    if (n == 1 && ch == '1') {
        return uniodeck_proto_v1_AvcMode_AVC_MODE_PHASE2_ENFORCING;
    }
    return uniodeck_proto_v1_AvcMode_AVC_MODE_PHASE1_LEDGER;
}

ud_status_t ud_capability_probe_ex(const ud_agent_config_t *cfg,
                                   bool dev_tap_video_ready,
                                   bool dev_tap_audio_ready,
                                   bool bridge_2b_ready,
                                   uniodeck_proto_v1_CapabilityManifest *out_manifest)
{
    if (out_manifest == NULL) {
        return UD_ERR_INVALID_ARG;
    }
    (void)cfg;
    memset(out_manifest, 0, sizeof(*out_manifest));

    bool has_snapshot = (access("/system/bin/snapshot_display", X_OK) == 0);
    bool has_uinput_bin = (access("/system/bin/uinput", X_OK) == 0);
    bool has_uinput_dev = (access("/dev/uinput", W_OK) == 0);
    bool has_kmsg = (access("/dev/kmsg", R_OK) == 0);

    if (dev_tap_video_ready) {
        out_manifest->tier = uniodeck_proto_v1_DeviceTier_TIER_DEV_NATIVE_1;
        out_manifest->display_primary = true;
        out_manifest->display_secondary = true;
        out_manifest->max_fps = 120u;
        out_manifest->primary_width = 1440u;
        out_manifest->primary_height = 3200u;
        out_manifest->secondary_width = 1920u;
        out_manifest->secondary_height = 1080u;
        out_manifest->atomic_privacy_blank = true;
    } else if (bridge_2b_ready) {
        out_manifest->tier = uniodeck_proto_v1_DeviceTier_TIER_PORTABLE_2B;
        out_manifest->display_primary = has_snapshot;
        out_manifest->display_secondary = false;
        out_manifest->max_fps = 10u;
        out_manifest->primary_width = 1080u;
        out_manifest->primary_height = 2400u;
        out_manifest->atomic_privacy_blank = false;
    } else {
        out_manifest->tier = uniodeck_proto_v1_DeviceTier_TIER_PORTABLE_2A;
        out_manifest->display_primary = has_snapshot;
        out_manifest->display_secondary = false;
        out_manifest->max_fps = 10u;
        out_manifest->primary_width = 1080u;
        out_manifest->primary_height = 2400u;
        out_manifest->atomic_privacy_blank = false;
    }

    out_manifest->audio_loopback = dev_tap_audio_ready;
    out_manifest->input_uinput = has_uinput_dev || has_uinput_bin;
    out_manifest->utf8_ime = bridge_2b_ready;
    out_manifest->clipboard_bidi = bridge_2b_ready;
    out_manifest->kmsg_pstore = has_kmsg;
    out_manifest->avc_mode = probe_avc_mode();

    add_cap_detail(out_manifest,
                   "dev_tap",
                   dev_tap_video_ready,
                   dev_tap_video_ready ? "local_socket_active" : "not_connected");
    add_cap_detail(out_manifest,
                   "bridge_2b",
                   bridge_2b_ready,
                   bridge_2b_ready ? "helper_bridge_ready" : "optional_bridge_not_installed");
    add_cap_detail(out_manifest,
                   "atomic_privacy",
                   out_manifest->atomic_privacy_blank,
                   out_manifest->atomic_privacy_blank
                       ? "per_frame_metadata_atomic"
                       : "portable_tier_non_atomic");
    add_cap_detail(out_manifest,
                   "audio_loopback",
                   out_manifest->audio_loopback,
                   out_manifest->audio_loopback ? "pcm_48k_socket" : "requires_tier1_tap");
    return UD_OK;
}

ud_status_t ud_capability_probe(const ud_agent_config_t *cfg,
                                bool dev_tap_ready,
                                bool bridge_2b_ready,
                                uniodeck_proto_v1_CapabilityManifest *out_manifest)
{
    return ud_capability_probe_ex(cfg, dev_tap_ready, dev_tap_ready, bridge_2b_ready, out_manifest);
}
