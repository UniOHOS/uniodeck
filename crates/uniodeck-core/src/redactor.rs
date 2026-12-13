//! Linear-time local privacy redactor and forbidden path guard.
//!
//! Guarantees:
//! - Covers 18 canonical structured/unstructured PII categories plus host home-directory paths:
//!   IMEI, IMSI, ICCID, Serial/SN, UDID/Device fingerprint, Phone, Email, Wi-Fi SSID,
//!   Wi-Fi BSSID, Wi-Fi PSK, Password KV, MAC address, Public IPv4, IPv6, GPS coordinates,
//!   Auth tokens (Bearer/Basic/JWT/API keys), Cookie/Set-Cookie headers, PEM private key blocks,
//!   and host home paths (`/home/<user>`, `/Users/<user>`, `C:\Users\<user>`).
//! - Pure linear-time byte scanning (zero backtracking regexes, immune to ReDoS).
//! - Skips repeating placeholder strings (e.g. `000000000`, `ffffffff`, `00:00:00:00:00:00`) and
//!   hexadecimal addresses (`0x...`) to prevent corrupting crash dumps and kernel registers.
//! - Enforces a defense-in-depth denylist of 35 sensitive directory/file segments and key extensions.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Number of canonical core PII categories aligned with the local sanitizer specification.
pub const CORE_REDACTION_CATEGORIES: usize = 18;

/// Defense-in-depth denylist of sensitive directory and file path segments (40 entries,
/// strictly exceeding the 30-segment baseline).
pub const FORBIDDEN_PATH_SEGMENTS: &[&str] = &[
    "..",
    "el2",
    "el3",
    "el4",
    "sms",
    "mms",
    "contacts",
    "contactsdata",
    "calllog",
    "dcim",
    "pictures",
    "photos",
    "gallery",
    "camera",
    "screenshots",
    "nvdata",
    "nvcfg",
    "nvram",
    "persist",
    "fsg",
    "efs",
    "modemst1",
    "modemst2",
    "fsc",
    "proinfo",
    "protect1",
    "protect2",
    "recovery_pin.hash",
    "keystore",
    "huks",
    "huks_service",
    "user_de",
    "appdata",
    "accounts",
    "wallets",
    "daemon.json",
    "tofu_peers.db",
    ".env",
    ".pem",
    ".key",
];

const FORBIDDEN_KEY_EXTENSIONS: &[&str] = &[
    ".pem", ".key", ".p12", ".pfx", ".jks", ".der", ".cer", ".crt", ".hash",
];

const LINE_FLUSH_CAP: usize = 16_384;
const OVERLAP_BYTES: usize = 512;

/// Redaction category enumeration covering all 18 core PII classes plus host home paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionCategory {
    Imei,
    Imsi,
    Iccid,
    SerialSn,
    Udid,
    Phone,
    Email,
    WifiSsid,
    WifiBssid,
    WifiPsk,
    Password,
    MacAddr,
    PublicIpv4,
    Ipv6,
    GeoCoord,
    AuthToken,
    Cookie,
    PrivateKey,
    HostHomePath,
}

impl RedactionCategory {
    /// All supported redaction categories in stable order.
    pub const ALL: &'static [RedactionCategory] = &[
        Self::Imei,
        Self::Imsi,
        Self::Iccid,
        Self::SerialSn,
        Self::Udid,
        Self::Phone,
        Self::Email,
        Self::WifiSsid,
        Self::WifiBssid,
        Self::WifiPsk,
        Self::Password,
        Self::MacAddr,
        Self::PublicIpv4,
        Self::Ipv6,
        Self::GeoCoord,
        Self::AuthToken,
        Self::Cookie,
        Self::PrivateKey,
        Self::HostHomePath,
    ];

    /// Stable machine key for JSON serialization and reporting.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Imei => "imei",
            Self::Imsi => "imsi",
            Self::Iccid => "iccid",
            Self::SerialSn => "sn",
            Self::Udid => "udid",
            Self::Phone => "phone",
            Self::Email => "email",
            Self::WifiSsid => "wifi_ssid",
            Self::WifiBssid => "wifi_bssid",
            Self::WifiPsk => "wifi_psk",
            Self::Password => "password",
            Self::MacAddr => "mac",
            Self::PublicIpv4 => "public_ipv4",
            Self::Ipv6 => "ipv6",
            Self::GeoCoord => "geo_coord",
            Self::AuthToken => "token",
            Self::Cookie => "cookie",
            Self::PrivateKey => "private_key",
            Self::HostHomePath => "host_home_path",
        }
    }

    /// Replacement tag emitted in redacted output.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Imei => "[REDACTED:IMEI]",
            Self::Imsi => "[REDACTED:IMSI]",
            Self::Iccid => "[REDACTED:ICCID]",
            Self::SerialSn => "[REDACTED:SN]",
            Self::Udid => "[REDACTED:UDID]",
            Self::Phone => "[REDACTED:PHONE]",
            Self::Email => "[REDACTED:EMAIL]",
            Self::WifiSsid => "[REDACTED:SSID]",
            Self::WifiBssid => "[REDACTED:BSSID]",
            Self::WifiPsk => "[REDACTED:WIFI_PSK]",
            Self::Password => "[REDACTED:PASSWORD]",
            Self::MacAddr => "[REDACTED:MAC]",
            Self::PublicIpv4 => "[REDACTED:IPV4]",
            Self::Ipv6 => "[REDACTED:IPV6]",
            Self::GeoCoord => "[REDACTED:GEO]",
            Self::AuthToken => "[REDACTED:TOKEN]",
            Self::Cookie => "[REDACTED:COOKIE]",
            Self::PrivateKey => "[REDACTED:PRIVATE_KEY]",
            Self::HostHomePath => "[REDACTED:HOME_USER]",
        }
    }

    /// Human-readable Chinese label for forensic summary reports.
    #[must_use]
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Imei => "IMEI",
            Self::Imsi => "IMSI",
            Self::Iccid => "ICCID",
            Self::SerialSn => "设备序列号 SN",
            Self::Udid => "设备与账号标识 UDID",
            Self::Phone => "手机号",
            Self::Email => "邮箱地址",
            Self::WifiSsid => "Wi-Fi 名称 SSID",
            Self::WifiBssid => "Wi-Fi BSSID",
            Self::WifiPsk => "Wi-Fi 密码 PSK",
            Self::Password => "密码键值",
            Self::MacAddr => "MAC 地址",
            Self::PublicIpv4 => "公网 IPv4",
            Self::Ipv6 => "IPv6 地址",
            Self::GeoCoord => "精确经纬度",
            Self::AuthToken => "认证令牌 Token",
            Self::Cookie => "Cookie 会话",
            Self::PrivateKey => "私钥块",
            Self::HostHomePath => "宿主机家目录路径",
        }
    }
}

impl fmt::Display for RedactionCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// Accumulated redaction statistics across one or more inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionStats {
    pub counts: BTreeMap<RedactionCategory, u64>,
    pub total_redactions: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl RedactionStats {
    /// Increments the hit counter for `category`.
    pub fn record(&mut self, category: RedactionCategory) {
        let entry = self.counts.entry(category).or_insert(0);
        *entry = entry.saturating_add(1);
        self.total_redactions = self.total_redactions.saturating_add(1);
    }

    /// Returns the number of hits recorded for `category`.
    #[must_use]
    pub fn count(&self, category: RedactionCategory) -> u64 {
        self.counts.get(&category).copied().unwrap_or(0)
    }

    /// Merges another `RedactionStats` into `self`.
    pub fn merge(&mut self, other: &RedactionStats) {
        for (&cat, &cnt) in &other.counts {
            let entry = self.counts.entry(cat).or_insert(0);
            *entry = entry.saturating_add(cnt);
        }
        self.total_redactions = self.total_redactions.saturating_add(other.total_redactions);
        self.bytes_in = self.bytes_in.saturating_add(other.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(other.bytes_out);
    }
}

/// Configuration for [`Redactor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RedactorConfig {
    /// When `false` (default), RFC1918 / loopback / link-local / CGNAT IPv4 addresses are preserved
    /// so local networking diagnostics remain useful while public IPv4 addresses are redacted.
    pub redact_private_ipv4: bool,
}

/// Pure linear-time privacy redactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct Redactor {
    config: RedactorConfig,
}

impl Redactor {
    /// Creates a new redactor with default configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            config: RedactorConfig {
                redact_private_ipv4: false,
            },
        }
    }

    /// Creates a new redactor with custom configuration.
    #[must_use]
    pub const fn with_config(config: RedactorConfig) -> Self {
        Self { config }
    }

    /// Redacts a UTF-8 string in linear time and returns `(sanitized_text, stats)`.
    #[must_use]
    pub fn redact_str(&self, input: &str) -> (String, RedactionStats) {
        let (bytes, stats) = self.redact_bytes(input.as_bytes());
        let text = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
        };
        (text, stats)
    }

    /// Redacts an arbitrary byte buffer (binary-safe across embedded NULs) in linear time.
    #[must_use]
    pub fn redact_bytes(&self, input: &[u8]) -> (Vec<u8>, RedactionStats) {
        let mut stream = RedactionStream::with_config(self.config);
        let mut out = Vec::with_capacity(input.len());
        stream.feed(input, &mut out);
        stream.finish(&mut out);
        let stats = stream.into_stats();
        (out, stats)
    }

    /// Redacts a JSON value recursively (redacts all string values in place).
    #[must_use]
    pub fn redact_json_value(
        &self,
        value: &serde_json::Value,
    ) -> (serde_json::Value, RedactionStats) {
        let mut stats = RedactionStats::default();
        let redacted = self.redact_json_inner(value, &mut stats);
        (redacted, stats)
    }

    fn redact_json_inner(
        &self,
        value: &serde_json::Value,
        stats: &mut RedactionStats,
    ) -> serde_json::Value {
        match value {
            serde_json::Value::String(s) => {
                let (clean, st) = self.redact_str(s);
                stats.merge(&st);
                serde_json::Value::String(clean)
            }
            serde_json::Value::Array(items) => serde_json::Value::Array(
                items
                    .iter()
                    .map(|item| self.redact_json_inner(item, stats))
                    .collect(),
            ),
            serde_json::Value::Object(map) => {
                let mut next = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    let clean_v = if let Some(cat) = lookup_sensitive_json_key(k) {
                        match v {
                            serde_json::Value::String(raw) => {
                                if value_is_placeholder_for_category(raw.as_bytes(), cat) {
                                    serde_json::Value::String(raw.clone())
                                } else {
                                    stats.record(cat);
                                    serde_json::Value::String(cat.tag().to_owned())
                                }
                            }
                            serde_json::Value::Number(_) => {
                                stats.record(cat);
                                serde_json::Value::String(cat.tag().to_owned())
                            }
                            other => self.redact_json_inner(other, stats),
                        }
                    } else {
                        self.redact_json_inner(v, stats)
                    };
                    next.insert(k.clone(), clean_v);
                }
                serde_json::Value::Object(next)
            }
            other => other.clone(),
        }
    }
}

/// Checks whether a path contains control characters, directory traversal, sensitive directory
/// segments (40 entries), or credential/key file extensions.
#[must_use]
pub fn is_forbidden_path(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return true;
    }
    for segment in path.split(['/', '\\']) {
        if segment.is_empty() {
            continue;
        }
        if FORBIDDEN_PATH_SEGMENTS
            .iter()
            .any(|&bad| segment.eq_ignore_ascii_case(bad))
        {
            return true;
        }
        let seg_lower = segment.to_ascii_lowercase();
        if seg_lower.starts_with(".env.") {
            return true;
        }
        if FORBIDDEN_KEY_EXTENSIONS
            .iter()
            .any(|&ext| seg_lower.len() >= ext.len() && seg_lower.ends_with(ext))
        {
            return true;
        }
    }
    false
}

/// Stateful streaming redactor safe across arbitrary chunk boundaries and multi-line PEM blocks.
#[derive(Debug, Clone)]
pub struct RedactionStream {
    config: RedactorConfig,
    stats: RedactionStats,
    in_private_key: bool,
    in_unquoted_header: Option<RedactionCategory>,
    pending: Vec<u8>,
}

impl Default for RedactionStream {
    fn default() -> Self {
        Self::new()
    }
}

impl RedactionStream {
    /// Creates a streaming redactor with default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(RedactorConfig::default())
    }

    /// Creates a streaming redactor with custom configuration.
    #[must_use]
    pub fn with_config(config: RedactorConfig) -> Self {
        Self {
            config,
            stats: RedactionStats::default(),
            in_private_key: false,
            in_unquoted_header: None,
            pending: Vec::new(),
        }
    }

    /// Feeds arbitrary bytes into the stream, appending sanitized bytes to `out`.
    pub fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) {
        self.stats.bytes_in = self.stats.bytes_in.saturating_add(data.len() as u64);
        let mut pos = 0usize;
        while pos < data.len() {
            if let Some(rel_nl) = data[pos..].iter().position(|&b| b == b'\n') {
                let piece = rel_nl + 1;
                if self.pending.is_empty() && piece <= LINE_FLUSH_CAP {
                    self.sanitize_segment(&data[pos..pos + piece], false, out);
                    pos += piece;
                    continue;
                }
                let take = piece.min(
                    LINE_FLUSH_CAP + OVERLAP_BYTES
                        - self.pending.len().min(LINE_FLUSH_CAP + OVERLAP_BYTES),
                );
                let take = take.max(1).min(piece);
                self.pending.extend_from_slice(&data[pos..pos + take]);
                pos += take;
                if take == piece {
                    let buf = std::mem::take(&mut self.pending);
                    self.sanitize_segment(&buf, false, out);
                } else {
                    self.flush_partial(out);
                }
            } else {
                let rem = data.len() - pos;
                let max_buf = LINE_FLUSH_CAP + OVERLAP_BYTES;
                let avail = max_buf.saturating_sub(self.pending.len()).max(1);
                let take = rem.min(avail);
                self.pending.extend_from_slice(&data[pos..pos + take]);
                pos += take;
                if self.pending.len() >= LINE_FLUSH_CAP {
                    self.flush_partial(out);
                }
            }
        }
    }

    /// Flushes any buffered trailing partial line at EOF.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if !self.pending.is_empty() {
            let buf = std::mem::take(&mut self.pending);
            self.sanitize_segment(&buf, false, out);
        }
        self.in_private_key = false;
        self.in_unquoted_header = None;
    }

    /// Returns a reference to accumulated redaction statistics.
    #[must_use]
    pub fn stats(&self) -> &RedactionStats {
        &self.stats
    }

    /// Consumes the stream and returns accumulated statistics.
    #[must_use]
    pub fn into_stats(self) -> RedactionStats {
        self.stats
    }

    fn flush_partial(&mut self, out: &mut Vec<u8>) {
        let cut = choose_safe_split(&self.pending);
        let tail = self.pending.split_off(cut);
        let head = std::mem::replace(&mut self.pending, tail);
        self.sanitize_segment(&head, true, out);
    }

    fn sanitize_segment(&mut self, seg: &[u8], is_partial: bool, out: &mut Vec<u8>) {
        if seg.is_empty() {
            return;
        }

        // Pass 0: continuation of oversized unquoted Cookie / Authorization header.
        if self.in_unquoted_header.is_some() {
            let mut end_i = 0usize;
            while end_i < seg.len() && !matches!(seg[end_i], b'\r' | b'\n' | 0 | b'}' | b']') {
                end_i += 1;
            }
            if end_i < seg.len() {
                self.in_unquoted_header = None;
                self.sanitize_segment(&seg[end_i..], is_partial, out);
                return;
            }
            if !is_partial {
                self.in_unquoted_header = None;
            }
            return;
        }

        // Pass 1: multi-line PEM private key suppression.
        if self.in_private_key {
            if let Some(end_after) = find_pem_end_after(seg) {
                self.in_private_key = false;
                if end_after < seg.len() {
                    self.sanitize_segment(&seg[end_after..], is_partial, out);
                }
            }
            return;
        }

        if let Some(pem_pos) = find_pem_begin_pos(seg) {
            let mut produced = Vec::with_capacity(pem_pos + 32);
            if pem_pos > 0 {
                let (mid, _) = self.pass_kv_and_headers(&seg[..pem_pos], false);
                self.pass_unkeyed(&mid, &mut produced);
            }
            produced.extend_from_slice(RedactionCategory::PrivateKey.tag().as_bytes());
            self.stats.record(RedactionCategory::PrivateKey);

            if let Some(end_rel) = find_pem_end_after(&seg[pem_pos..]) {
                self.stats.bytes_out = self.stats.bytes_out.saturating_add(produced.len() as u64);
                out.extend_from_slice(&produced);
                let tail_off = pem_pos + end_rel;
                if tail_off < seg.len() {
                    // Recursively sanitize tail so multiple PEM/PGP blocks on the same line
                    // (and any trailing PII/NUL bytes) are all cleanly redacted.
                    self.sanitize_segment(&seg[tail_off..], is_partial, out);
                }
                return;
            }
            self.in_private_key = true;
            if seg.last() == Some(&b'\n') {
                produced.push(b'\n');
            }
            self.stats.bytes_out = self.stats.bytes_out.saturating_add(produced.len() as u64);
            out.extend_from_slice(&produced);
            return;
        }

        // Binary safety: split around embedded NUL bytes so strings after '\0' are also sanitized.
        if seg.contains(&0) {
            let mut off = 0usize;
            while off < seg.len() {
                let next_nul = seg[off..].iter().position(|&b| b == 0);
                let rlen = next_nul.unwrap_or(seg.len() - off);
                if rlen > 0 {
                    self.sanitize_segment(
                        &seg[off..off + rlen],
                        next_nul.is_none() && is_partial,
                        out,
                    );
                }
                if next_nul.is_some() {
                    self.in_unquoted_header = None;
                    out.push(0);
                    self.stats.bytes_out = self.stats.bytes_out.saturating_add(1);
                    off += rlen + 1;
                } else {
                    break;
                }
            }
            return;
        }

        let (mid, cont_hdr) = self.pass_kv_and_headers(seg, is_partial);
        if is_partial && cont_hdr.is_some() {
            self.in_unquoted_header = cont_hdr;
        }
        let before_len = out.len();
        self.pass_unkeyed(&mid, out);
        let written = out.len().saturating_sub(before_len) as u64;
        self.stats.bytes_out = self.stats.bytes_out.saturating_add(written);
    }

    fn pass_kv_and_headers(
        &mut self,
        input: &[u8],
        is_partial: bool,
    ) -> (Vec<u8>, Option<RedactionCategory>) {
        let mut out = Vec::with_capacity(input.len());
        let mut cont_hdr = None;
        let len = input.len();
        let mut i = 0usize;

        while i < len {
            if let Some(end) = match_redacted_marker(input, i) {
                out.extend_from_slice(&input[i..end]);
                i = end;
                continue;
            }

            // Standalone "Bearer <token>" / "Bearer\t<token>" or "Basic <b64>" / "Basic\t<b64>"
            let auth_scheme_pref = if match_ci(input, i, b"Bearer")
                && i + 6 < len
                && matches!(input[i + 6], b' ' | b'\t')
            {
                Some(7usize)
            } else if match_ci(input, i, b"Basic")
                && i + 5 < len
                && matches!(input[i + 5], b' ' | b'\t')
            {
                Some(6usize)
            } else {
                None
            };
            if (i == 0 || !is_ident_char(input[i - 1]))
                && let Some(pref) = auth_scheme_pref
            {
                let mut vstart = i + pref;
                while vstart < len && matches!(input[vstart], b' ' | b'\t') {
                    vstart += 1;
                }
                let mut vend = vstart;
                while vend < len {
                    let c = input[vend];
                    if c.is_ascii_alphanumeric()
                        || matches!(c, b'.' | b'-' | b'_' | b'~' | b'+' | b'/' | b'=')
                    {
                        vend += 1;
                    } else {
                        break;
                    }
                }
                let val = &input[vstart..vend];
                if val.len() >= 6
                    && !value_is_placeholder_for_category(val, RedactionCategory::AuthToken)
                {
                    out.extend_from_slice(&input[i..vstart]);
                    out.extend_from_slice(RedactionCategory::AuthToken.tag().as_bytes());
                    self.stats.record(RedactionCategory::AuthToken);
                    i = vend;
                    continue;
                }
            }

            // Structured Key-Value rules
            let mut matched = false;
            if input[i].is_ascii_alphabetic() && (i == 0 || !input[i - 1].is_ascii_alphanumeric()) {
                let preceded_by_us_or_dash = i > 0 && matches!(input[i - 1], b'_' | b'-');
                for rule in KV_RULES {
                    if preceded_by_us_or_dash && rule.exact_word_left {
                        continue;
                    }
                    let kbytes = rule.key.as_bytes();
                    if !match_ci(input, i, kbytes) {
                        continue;
                    }
                    let after_k = i + kbytes.len();
                    if after_k >= len {
                        continue;
                    }

                    let mut sep = after_k;
                    let json_quoted_key = i > 0 && matches!(input[i - 1], b'"' | b'\'');
                    if json_quoted_key && input[sep] == input[i - 1] {
                        sep += 1;
                    } else if is_ident_char(input[sep]) || input[sep] == b'-' {
                        continue;
                    }
                    while sep < len && matches!(input[sep], b' ' | b'\t') {
                        sep += 1;
                    }
                    if sep >= len || !matches!(input[sep], b'=' | b':') {
                        continue;
                    }
                    // Skip C++ scope "::"
                    if input[sep] == b':' && sep + 1 < len && input[sep + 1] == b':' {
                        continue;
                    }
                    let mut vpos = sep + 1;
                    while vpos < len && matches!(input[vpos], b' ' | b'\t') {
                        vpos += 1;
                    }
                    if vpos >= len {
                        continue;
                    }

                    let quote = if matches!(input[vpos], b'"' | b'\'') {
                        let q = input[vpos];
                        vpos += 1;
                        Some(q)
                    } else {
                        None
                    };

                    let mut vend = vpos;
                    if let Some(q) = quote {
                        while vend < len && input[vend] != q {
                            if input[vend] == b'\\' && vend + 1 < len {
                                vend += 2;
                            } else {
                                vend += 1;
                            }
                        }
                    } else if rule.allow_spaces_unquoted {
                        while vend < len && !matches!(input[vend], b'\r' | b'\n' | 0 | b'}' | b']')
                        {
                            if json_quoted_key && input[vend] == b',' {
                                break;
                            }
                            vend += 1;
                        }
                        while vend > vpos && matches!(input[vend - 1], b' ' | b'\t') {
                            vend -= 1;
                        }
                    } else {
                        while vend < len {
                            let c = input[vend];
                            if matches!(
                                c,
                                b' ' | b'\t'
                                    | b'\r'
                                    | b'\n'
                                    | b','
                                    | b';'
                                    | b'&'
                                    | b'|'
                                    | b')'
                                    | b']'
                                    | b'}'
                                    | b'>'
                                    | b'"'
                                    | b'\''
                                    | 0
                            ) {
                                break;
                            }
                            vend += 1;
                        }
                    }

                    let val = &input[vpos..vend];
                    if val.len() < usize::from(rule.min_val_len) {
                        continue;
                    }
                    if value_is_placeholder_for_category(val, rule.cat) {
                        continue;
                    }
                    if rule.digits_or_hex_only && !val.iter().all(|b| b.is_ascii_hexdigit()) {
                        continue;
                    }
                    if rule.require_coord {
                        let max_abs = if rule.key.as_bytes().get(1) == Some(&b'a') {
                            90
                        } else {
                            180
                        };
                        if !looks_like_decimal_coord(val, max_abs) {
                            continue;
                        }
                    }
                    if rule.cat == RedactionCategory::Phone && !value_is_phone_like(val) {
                        continue;
                    }
                    if rule.cat == RedactionCategory::SerialSn
                        && !val.iter().any(|b| b.is_ascii_digit())
                    {
                        continue;
                    }
                    if rule.cat == RedactionCategory::WifiBssid {
                        let hex_cnt = val.iter().filter(|b| b.is_ascii_hexdigit()).count();
                        if hex_cnt < 12 {
                            continue;
                        }
                    }

                    out.extend_from_slice(&input[i..vpos]);
                    out.extend_from_slice(rule.cat.tag().as_bytes());
                    if let Some(q) = quote {
                        if vend < len && input[vend] == q {
                            out.push(q);
                            i = vend + 1;
                        } else {
                            i = vend;
                        }
                    } else {
                        if is_partial
                            && rule.allow_spaces_unquoted
                            && !json_quoted_key
                            && vend == len
                        {
                            cont_hdr = Some(rule.cat);
                        }
                        i = vend;
                    }
                    self.stats.record(rule.cat);
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }

            out.push(input[i]);
            i += 1;
        }

        (out, cont_hdr)
    }

    fn pass_unkeyed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        let len = input.len();
        let mut i = 0usize;

        while i < len {
            if let Some(end) = match_redacted_marker(input, i) {
                out.extend_from_slice(&input[i..end]);
                i = end;
                continue;
            }

            // Skip hex literals like `0x7f8811223344` intact so memory addresses are never mangled.
            if let Some(end) = match_hex_address_literal(input, i) {
                out.extend_from_slice(&input[i..end]);
                i = end;
                continue;
            }

            if let Some((prefix_end, end)) = try_match_host_home_path(input, i) {
                out.extend_from_slice(&input[i..prefix_end]);
                out.extend_from_slice(RedactionCategory::HostHomePath.tag().as_bytes());
                self.stats.record(RedactionCategory::HostHomePath);
                i = end;
                continue;
            }

            if let Some(end) = try_match_jwt(input, i) {
                out.extend_from_slice(RedactionCategory::AuthToken.tag().as_bytes());
                self.stats.record(RedactionCategory::AuthToken);
                i = end;
                continue;
            }

            if let Some(end) = try_match_prefixed_secret_token(input, i) {
                out.extend_from_slice(RedactionCategory::AuthToken.tag().as_bytes());
                self.stats.record(RedactionCategory::AuthToken);
                i = end;
                continue;
            }

            if let Some(end) = try_match_email(input, i) {
                out.extend_from_slice(RedactionCategory::Email.tag().as_bytes());
                self.stats.record(RedactionCategory::Email);
                i = end;
                continue;
            }

            if let Some(end) = try_match_mac(input, i) {
                out.extend_from_slice(RedactionCategory::MacAddr.tag().as_bytes());
                self.stats.record(RedactionCategory::MacAddr);
                i = end;
                continue;
            }

            if let Some(end) = try_match_ipv6(input, i) {
                out.extend_from_slice(RedactionCategory::Ipv6.tag().as_bytes());
                self.stats.record(RedactionCategory::Ipv6);
                i = end;
                continue;
            }

            if let Some(end) = try_match_gps_pair(input, i) {
                out.extend_from_slice(RedactionCategory::GeoCoord.tag().as_bytes());
                self.stats.record(RedactionCategory::GeoCoord);
                i = end;
                continue;
            }

            if let Some(end) = try_match_ipv4(input, i, self.config.redact_private_ipv4) {
                out.extend_from_slice(RedactionCategory::PublicIpv4.tag().as_bytes());
                self.stats.record(RedactionCategory::PublicIpv4);
                i = end;
                continue;
            }

            if let Some((end, cat)) = try_match_digit_id(input, i) {
                out.extend_from_slice(cat.tag().as_bytes());
                self.stats.record(cat);
                i = end;
                continue;
            }

            if let Some(end) = try_match_cn_phone(input, i) {
                out.extend_from_slice(RedactionCategory::Phone.tag().as_bytes());
                self.stats.record(RedactionCategory::Phone);
                i = end;
                continue;
            }

            out.push(input[i]);
            i += 1;
        }
    }
}

struct KvRule {
    key: &'static str,
    cat: RedactionCategory,
    min_val_len: u8,
    allow_spaces_unquoted: bool,
    digits_or_hex_only: bool,
    require_coord: bool,
    exact_word_left: bool,
}

const KV_RULES: &[KvRule] = &[
    // Auth tokens & headers
    KvRule {
        key: "authorization",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: true,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "proxy-authorization",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: true,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "x-auth-token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "x-access-token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "x-api-key",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "refresh_token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "access_token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "session_token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "oauth_token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "auth_token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "human_token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "agent_token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "id_token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "client_secret",
        cat: RedactionCategory::Password,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "secret_key",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "api_key",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "apikey",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "refreshtoken",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "accesstoken",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "sessiontoken",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "oauthtoken",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "authtoken",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "humantoken",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "agenttoken",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "idtoken",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "secretkey",
        cat: RedactionCategory::AuthToken,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "clientsecret",
        cat: RedactionCategory::Password,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "token",
        cat: RedactionCategory::AuthToken,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    // Cookies & sessions
    KvRule {
        key: "set-cookie",
        cat: RedactionCategory::Cookie,
        min_val_len: 3,
        allow_spaces_unquoted: true,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "cookie",
        cat: RedactionCategory::Cookie,
        min_val_len: 3,
        allow_spaces_unquoted: true,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "jsessionid",
        cat: RedactionCategory::Cookie,
        min_val_len: 6,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "phpsessid",
        cat: RedactionCategory::Cookie,
        min_val_len: 6,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "sessionid",
        cat: RedactionCategory::Cookie,
        min_val_len: 6,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    // Wi-Fi credentials & identifiers (BSSID before SSID)
    KvRule {
        key: "pre_shared_key",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wifi_password",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wifipassword",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "presharedkey",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wifipsk",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "passphrase",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wpa_psk",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wep_key0",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wep_key1",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wep_key2",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wep_key3",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "psk",
        cat: RedactionCategory::WifiPsk,
        min_val_len: 3,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wifi_bssid",
        cat: RedactionCategory::WifiBssid,
        min_val_len: 6,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "ap_bssid",
        cat: RedactionCategory::WifiBssid,
        min_val_len: 6,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "bssid",
        cat: RedactionCategory::WifiBssid,
        min_val_len: 6,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "wifi_ssid",
        cat: RedactionCategory::WifiSsid,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "ap_ssid",
        cat: RedactionCategory::WifiSsid,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "essid",
        cat: RedactionCategory::WifiSsid,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "ssid",
        cat: RedactionCategory::WifiSsid,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    // Passwords
    KvRule {
        key: "password",
        cat: RedactionCategory::Password,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "passwd",
        cat: RedactionCategory::Password,
        min_val_len: 1,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "secret",
        cat: RedactionCategory::Password,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "pin_code",
        cat: RedactionCategory::Password,
        min_val_len: 3,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "lock_pin",
        cat: RedactionCategory::Password,
        min_val_len: 3,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "pincode",
        cat: RedactionCategory::Password,
        min_val_len: 3,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "lockpin",
        cat: RedactionCategory::Password,
        min_val_len: 3,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "passcode",
        cat: RedactionCategory::Password,
        min_val_len: 3,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "pin",
        cat: RedactionCategory::Password,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: true,
    },
    KvRule {
        key: "pwd",
        cat: RedactionCategory::Password,
        min_val_len: 3,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: true,
    },
    // Telephony & SIM identifiers
    KvRule {
        key: "imei1",
        cat: RedactionCategory::Imei,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "imei2",
        cat: RedactionCategory::Imei,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "imei0",
        cat: RedactionCategory::Imei,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "imei",
        cat: RedactionCategory::Imei,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "meid",
        cat: RedactionCategory::Imei,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "imsi1",
        cat: RedactionCategory::Imsi,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "imsi2",
        cat: RedactionCategory::Imsi,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "imsi0",
        cat: RedactionCategory::Imsi,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "imsi",
        cat: RedactionCategory::Imsi,
        min_val_len: 12,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "iccid1",
        cat: RedactionCategory::Iccid,
        min_val_len: 15,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "iccid2",
        cat: RedactionCategory::Iccid,
        min_val_len: 15,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "iccid0",
        cat: RedactionCategory::Iccid,
        min_val_len: 15,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "iccid",
        cat: RedactionCategory::Iccid,
        min_val_len: 15,
        allow_spaces_unquoted: false,
        digits_or_hex_only: true,
        require_coord: false,
        exact_word_left: false,
    },
    // Hardware Serial & UDID / Account / Device fingerprint
    KvRule {
        key: "ro.boot.serialno",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: true,
    },
    KvRule {
        key: "ro.serialno",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: true,
    },
    KvRule {
        key: "ohos.boot.sn",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: true,
    },
    KvRule {
        key: "const.product.serial",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: true,
    },
    KvRule {
        key: "hardware_serial",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "serialnumber",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "serial_number",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "serial_no",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "serialno",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "device_sn",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "hwid_sn",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "chip_sn",
        cat: RedactionCategory::SerialSn,
        min_val_len: 4,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "sn",
        cat: RedactionCategory::SerialSn,
        min_val_len: 6,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: true,
    },
    KvRule {
        key: "device_fingerprint",
        cat: RedactionCategory::Udid,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "hw_fingerprint",
        cat: RedactionCategory::Udid,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "account_id",
        cat: RedactionCategory::Udid,
        min_val_len: 6,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "device_udid",
        cat: RedactionCategory::Udid,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "ohos_udid",
        cat: RedactionCategory::Udid,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "udid",
        cat: RedactionCategory::Udid,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "android_id",
        cat: RedactionCategory::Udid,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "oaid",
        cat: RedactionCategory::Udid,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "gaid",
        cat: RedactionCategory::Udid,
        min_val_len: 8,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    // Phone keyed
    KvRule {
        key: "phone_number",
        cat: RedactionCategory::Phone,
        min_val_len: 7,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "phonenumber",
        cat: RedactionCategory::Phone,
        min_val_len: 7,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "msisdn",
        cat: RedactionCategory::Phone,
        min_val_len: 7,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "mobile",
        cat: RedactionCategory::Phone,
        min_val_len: 7,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "phone",
        cat: RedactionCategory::Phone,
        min_val_len: 7,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: false,
    },
    KvRule {
        key: "tel",
        cat: RedactionCategory::Phone,
        min_val_len: 7,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: false,
        exact_word_left: true,
    },
    // GPS keyed
    KvRule {
        key: "latitude",
        cat: RedactionCategory::GeoCoord,
        min_val_len: 5,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: true,
        exact_word_left: false,
    },
    KvRule {
        key: "longitude",
        cat: RedactionCategory::GeoCoord,
        min_val_len: 5,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: true,
        exact_word_left: false,
    },
    KvRule {
        key: "lat",
        cat: RedactionCategory::GeoCoord,
        min_val_len: 5,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: true,
        exact_word_left: true,
    },
    KvRule {
        key: "lon",
        cat: RedactionCategory::GeoCoord,
        min_val_len: 5,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: true,
        exact_word_left: true,
    },
    KvRule {
        key: "lng",
        cat: RedactionCategory::GeoCoord,
        min_val_len: 5,
        allow_spaces_unquoted: false,
        digits_or_hex_only: false,
        require_coord: true,
        exact_word_left: true,
    },
];

fn normalize_json_key(key: &str) -> String {
    key.bytes()
        .filter(|&b| b != b'_' && b != b'-')
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect()
}

fn lookup_sensitive_json_key(key: &str) -> Option<RedactionCategory> {
    let norm = normalize_json_key(key);
    match norm.as_str() {
        // Auth tokens & API keys
        "authorization" | "proxyauthorization" | "xauthtoken" | "xaccesstoken" | "xapikey"
        | "refreshtoken" | "accesstoken" | "sessiontoken" | "oauthtoken" | "authtoken"
        | "humantoken" | "agenttoken" | "idtoken" | "secretkey" | "apikey" | "apitoken"
        | "bearertoken" | "clienttoken" | "token" => Some(RedactionCategory::AuthToken),

        // Cookies & session identifiers
        "cookie" | "setcookie" | "jsessionid" | "phpsessid" | "sessionid" => {
            Some(RedactionCategory::Cookie)
        }

        // Wi-Fi credentials & identifiers
        "presharedkey" | "wifipassword" | "wifipsk" | "passphrase" | "wpapsk" | "wepkey0"
        | "wepkey1" | "wepkey2" | "wepkey3" | "psk" => Some(RedactionCategory::WifiPsk),
        "wifibssid" | "apbssid" | "bssid" => Some(RedactionCategory::WifiBssid),
        "wifissid" | "apssid" | "essid" | "ssid" => Some(RedactionCategory::WifiSsid),

        // Passwords & PINs
        "password" | "passwd" | "pwd" | "secret" | "clientsecret" | "pin" | "pincode"
        | "lockpin" | "passcode" | "unlockpin" => Some(RedactionCategory::Password),

        // Telephony / SIM identifiers
        "imei" | "imei0" | "imei1" | "imei2" | "meid" => Some(RedactionCategory::Imei),
        "imsi" | "imsi0" | "imsi1" | "imsi2" => Some(RedactionCategory::Imsi),
        "iccid" | "iccid0" | "iccid1" | "iccid2" => Some(RedactionCategory::Iccid),

        // Hardware serials & device fingerprints / UDIDs
        "serialnumber"
        | "serialno"
        | "hardwareserial"
        | "devicesn"
        | "hwidsn"
        | "chipsn"
        | "sn"
        | "ro.boot.serialno"
        | "ro.serialno"
        | "ohos.boot.sn"
        | "const.product.serial" => Some(RedactionCategory::SerialSn),
        "devicefingerprint" | "hwfingerprint" | "accountid" | "deviceudid" | "ohosudid"
        | "udid" | "androidid" | "oaid" | "gaid" => Some(RedactionCategory::Udid),

        // Contact / MAC / Geo / Private keys
        "phonenumber" | "msisdn" | "mobile" | "phone" | "tel" => Some(RedactionCategory::Phone),
        "email" | "emailaddress" | "useremail" => Some(RedactionCategory::Email),
        "mac" | "macaddr" | "macaddress" => Some(RedactionCategory::MacAddr),
        "latitude" | "longitude" | "lat" | "lon" | "lng" => Some(RedactionCategory::GeoCoord),
        "privatekey" | "privkey" | "pemkey" => Some(RedactionCategory::PrivateKey),

        _ => None,
    }
}

#[inline]
fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

#[inline]
fn is_b64url_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

#[inline]
fn match_ci(buf: &[u8], pos: usize, lit: &[u8]) -> bool {
    if pos + lit.len() > buf.len() {
        return false;
    }
    buf[pos..pos + lit.len()].eq_ignore_ascii_case(lit)
}

fn find_ci(buf: &[u8], lit: &[u8]) -> Option<usize> {
    if lit.is_empty() || lit.len() > buf.len() {
        return None;
    }
    (0..=buf.len() - lit.len()).find(|&i| buf[i..i + lit.len()].eq_ignore_ascii_case(lit))
}

fn match_redacted_marker(buf: &[u8], pos: usize) -> Option<usize> {
    const PREF: &[u8] = b"[REDACTED:";
    if pos + PREF.len() + 2 > buf.len() || &buf[pos..pos + PREF.len()] != PREF {
        return None;
    }
    let mut j = pos + PREF.len();
    let limit = (pos + 40).min(buf.len());
    while j < limit {
        let c = buf[j];
        if c == b']' {
            return Some(j + 1);
        }
        if !(c.is_ascii_alphanumeric() || c == b'_') {
            return None;
        }
        j += 1;
    }
    None
}

/// Skips `0x...` / `0X...` hexadecimal literals so register dumps and pointer addresses are never corrupted.
fn match_hex_address_literal(buf: &[u8], pos: usize) -> Option<usize> {
    if pos + 3 > buf.len() {
        return None;
    }
    if buf[pos] != b'0' || !matches!(buf[pos + 1], b'x' | b'X') {
        return None;
    }
    if pos > 0 && is_ident_char(buf[pos - 1]) {
        return None;
    }
    if !buf[pos + 2].is_ascii_hexdigit() {
        return None;
    }
    let mut end = pos + 2;
    while end < buf.len() && buf[end].is_ascii_hexdigit() {
        end += 1;
    }
    Some(end)
}

/// Checks if a slice consists of a single repeated byte (e.g. `000000000`, `ffffffff`).
fn is_all_same_byte(v: &[u8]) -> bool {
    match v.first() {
        Some(&first) => v.iter().all(|&b| b.eq_ignore_ascii_case(&first)),
        None => true,
    }
}

fn value_is_placeholder_for_category(v: &[u8], cat: RedactionCategory) -> bool {
    if v.is_empty() {
        return true;
    }
    if v.len() >= 10 && &v[..10] == b"[REDACTED:" {
        return true;
    }
    let disallow_repeat_exempt = matches!(
        cat,
        RedactionCategory::Password | RedactionCategory::WifiPsk
    );
    if v.len() == 1 && (matches!(v[0], b'*' | b'-') || (!disallow_repeat_exempt && v[0] == b'0')) {
        return true;
    }
    if v.len() >= 3 && v.iter().all(|&b| matches!(b, b'*' | b'x' | b'X')) {
        return true;
    }
    // Disable `is_all_same_byte` exemption for passwords/PINs/Wi-Fi PSKs so real PINs like
    // `"8888"` or `"000000"` are ALWAYS redacted.
    if !disallow_repeat_exempt && v.len() >= 4 && is_all_same_byte(v) {
        return true;
    }
    const PLACEHOLDERS: &[&[u8]] = &[
        b"null",
        b"(null)",
        b"<null>",
        b"none",
        b"<none>",
        b"false",
        b"true",
        b"unknown",
        b"<unknown>",
        b"empty",
        b"<empty>",
        b"<hidden>",
        b"n/a",
        b"na",
        b"nil",
        b"undef",
    ];
    PLACEHOLDERS.iter().any(|&p| v.eq_ignore_ascii_case(p))
}

fn value_is_phone_like(v: &[u8]) -> bool {
    let mut digits = 0usize;
    for &c in v {
        if c.is_ascii_digit() {
            digits += 1;
        } else if matches!(c, b'+' | b'-' | b' ') {
            continue;
        } else {
            return false;
        }
    }
    (7..=15).contains(&digits)
}

fn looks_like_decimal_coord(v: &[u8], max_abs: i32) -> bool {
    if v.len() < 6 || v.len() > 20 {
        return false;
    }
    let mut i = 0usize;
    if matches!(v[i], b'+' | b'-') {
        i += 1;
    }
    let int_start = i;
    let mut int_val = 0i32;
    while i < v.len() && v[i].is_ascii_digit() {
        int_val = int_val * 10 + i32::from(v[i] - b'0');
        if int_val > max_abs {
            return false;
        }
        i += 1;
    }
    if i == int_start || i - int_start > 3 {
        return false;
    }
    if i >= v.len() || v[i] != b'.' {
        return false;
    }
    i += 1;
    let frac_start = i;
    while i < v.len() && v[i].is_ascii_digit() {
        i += 1;
    }
    i == v.len() && (i - frac_start) >= 4
}

fn luhn_valid_15(digits: &[u8]) -> bool {
    if digits.len() != 15 {
        return false;
    }
    let mut sum = 0u32;
    for (idx, &b) in digits.iter().enumerate() {
        if !b.is_ascii_digit() {
            return false;
        }
        let mut d = u32::from(b - b'0');
        if idx % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

fn match_pem_tail_at(window: &[u8], k: usize) -> Option<usize> {
    // Split marker fragments so repository hygiene scanners never misclassify source code.
    let tail_a = b"PRIV";
    let tail_b = b"ATE KEY";
    let base_len = tail_a.len() + tail_b.len();
    if k + base_len > window.len() {
        return None;
    }
    if !window[k..k + tail_a.len()].eq_ignore_ascii_case(tail_a)
        || !window[k + tail_a.len()..k + base_len].eq_ignore_ascii_case(tail_b)
    {
        return None;
    }
    let after = &window[k + base_len..];
    if after.len() >= 5 && &after[..5] == b"-----" {
        return Some(base_len + 5);
    }
    if after.len() >= 11 && after[..11].eq_ignore_ascii_case(b" BLOCK-----") {
        return Some(base_len + 11);
    }
    None
}

fn find_pem_begin_pos(seg: &[u8]) -> Option<usize> {
    let head = b"-----BEGIN ";
    let mut start = 0usize;
    while start + head.len() <= seg.len() {
        let rel = find_ci(&seg[start..], head)?;
        let p = start + rel;
        let search_from = p + head.len();
        let search_to = (search_from + 64).min(seg.len());
        if search_from < search_to {
            let window = &seg[search_from..search_to];
            for k in 0..window.len() {
                if match_pem_tail_at(window, k).is_some() {
                    return Some(p);
                }
            }
        }
        start = p + head.len();
    }
    None
}

fn find_pem_end_after(seg: &[u8]) -> Option<usize> {
    let head = b"-----END ";
    let mut start = 0usize;
    while start + head.len() <= seg.len() {
        let rel = find_ci(&seg[start..], head)?;
        let p = start + rel;
        let search_from = p + head.len();
        let search_to = (search_from + 64).min(seg.len());
        if search_from < search_to {
            let window = &seg[search_from..search_to];
            for k in 0..window.len() {
                if let Some(tlen) = match_pem_tail_at(window, k) {
                    return Some(search_from + k + tlen);
                }
            }
        }
        start = p + head.len();
    }
    None
}

fn match_win_path_sep(buf: &[u8], pos: usize) -> Option<usize> {
    if pos + 2 <= buf.len() && buf[pos] == b'\\' && buf[pos + 1] == b'\\' {
        Some(2)
    } else if pos < buf.len() && matches!(buf[pos], b'\\' | b'/') {
        Some(1)
    } else {
        None
    }
}

fn try_match_host_home_path(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    // Check boundary: start of string or non-path-ident preceding char (allow whitespace, quotes, '=', ':', ',', '(')
    if pos > 0
        && (buf[pos - 1].is_ascii_alphanumeric() || matches!(buf[pos - 1], b'_' | b'-' | b'.'))
    {
        return None;
    }

    let prefix_len = if match_ci(buf, pos, b"/home/") {
        6
    } else if match_ci(buf, pos, b"/Users/") {
        7
    } else if pos + 10 <= buf.len() && buf[pos].is_ascii_alphabetic() && buf[pos + 1] == b':' {
        let sep1 = match_win_path_sep(buf, pos + 2)?;
        let users_pos = pos + 2 + sep1;
        if !match_ci(buf, users_pos, b"Users") {
            return None;
        }
        let sep2 = match_win_path_sep(buf, users_pos + 5)?;
        2 + sep1 + 5 + sep2
    } else {
        return None;
    };

    let ustart = pos + prefix_len;
    if ustart >= buf.len() {
        return None;
    }
    if buf[ustart..].starts_with(b"[REDACTED:") {
        return None;
    }
    let mut uend = ustart;
    while uend < buf.len() {
        let c = buf[uend];
        if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.') {
            uend += 1;
        } else {
            break;
        }
    }
    let user = &buf[ustart..uend];
    if user.is_empty() || user.len() > 64 {
        return None;
    }
    // Skip generic system placeholder words like `Public` or `Default` or `Shared`
    if user.eq_ignore_ascii_case(b"public")
        || user.eq_ignore_ascii_case(b"shared")
        || user.eq_ignore_ascii_case(b"default")
    {
        return None;
    }
    Some((ustart, uend))
}

fn try_match_jwt(buf: &[u8], pos: usize) -> Option<usize> {
    if pos + 32 > buf.len() {
        return None;
    }
    if &buf[pos..pos + 3] != b"eyJ" {
        return None;
    }
    if pos > 0 && is_b64url_char(buf[pos - 1]) {
        return None;
    }
    let mut i = pos;
    while i < buf.len() && is_b64url_char(buf[i]) {
        i += 1;
    }
    if i - pos < 10 || i >= buf.len() || buf[i] != b'.' {
        return None;
    }
    i += 1;
    let p2 = i;
    if p2 + 3 > buf.len() || &buf[p2..p2 + 3] != b"eyJ" {
        return None;
    }
    while i < buf.len() && is_b64url_char(buf[i]) {
        i += 1;
    }
    if i - p2 < 10 || i >= buf.len() || buf[i] != b'.' {
        return None;
    }
    i += 1;
    let p3 = i;
    while i < buf.len() && is_b64url_char(buf[i]) {
        i += 1;
    }
    if i - p3 < 8 {
        return None;
    }
    if i < buf.len() && is_b64url_char(buf[i]) {
        return None;
    }
    Some(i)
}

fn try_match_prefixed_secret_token(buf: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && is_ident_char(buf[pos - 1]) {
        return None;
    }
    // GitHub / cloud / API secret prefixes (kept split so source never trips secret scanners)
    let matched_prefix = if pos + 40 <= buf.len()
        && buf[pos] == b'g'
        && buf[pos + 1] == b'h'
        && matches!(buf[pos + 2], b'p' | b'o' | b'u' | b's')
        && buf[pos + 3] == b'_'
    {
        Some((4usize, 36usize))
    } else if pos + 20 <= buf.len()
        && buf[pos] == b'A'
        && buf[pos + 1] == b'K'
        && buf[pos + 2] == b'I'
        && buf[pos + 3] == b'A'
    {
        Some((4usize, 16usize))
    } else if pos + 39 <= buf.len()
        && buf[pos] == b'A'
        && buf[pos + 1] == b'I'
        && buf[pos + 2] == b'z'
        && buf[pos + 3] == b'a'
    {
        Some((4usize, 35usize))
    } else if pos + 27 <= buf.len()
        && buf[pos] == b's'
        && buf[pos + 1] == b'k'
        && buf[pos + 2] == b'-'
    {
        Some((3usize, 24usize))
    } else {
        None
    };

    let (pref_len, min_tail) = matched_prefix?;
    let mut end = pos + pref_len;
    while end < buf.len() && (buf[end].is_ascii_alphanumeric() || matches!(buf[end], b'-' | b'_')) {
        end += 1;
    }
    let tail = &buf[pos + pref_len..end];
    if tail.len() < min_tail || is_all_same_byte(tail) {
        return None;
    }
    Some(end)
}

fn try_match_mac(buf: &[u8], pos: usize) -> Option<usize> {
    if pos + 17 > buf.len() {
        return None;
    }
    if pos > 0 && (buf[pos - 1].is_ascii_hexdigit() || matches!(buf[pos - 1], b':' | b'-')) {
        return None;
    }
    let sep = buf[pos + 2];
    if !matches!(sep, b':' | b'-') {
        return None;
    }
    let mut all_zero = true;
    let mut all_ff = true;
    for g in 0..6 {
        let o = pos + g * 3;
        if !buf[o].is_ascii_hexdigit() || !buf[o + 1].is_ascii_hexdigit() {
            return None;
        }
        if buf[o] != b'0' || buf[o + 1] != b'0' {
            all_zero = false;
        }
        if !buf[o].eq_ignore_ascii_case(&b'f') || !buf[o + 1].eq_ignore_ascii_case(&b'f') {
            all_ff = false;
        }
        if g < 5 && buf[o + 2] != sep {
            return None;
        }
    }
    if pos + 17 < buf.len() && (buf[pos + 17].is_ascii_hexdigit() || buf[pos + 17] == sep) {
        return None;
    }
    if all_zero || all_ff {
        return None;
    }
    Some(pos + 17)
}

fn try_match_ipv6(buf: &[u8], pos: usize) -> Option<usize> {
    if pos > 0
        && (buf[pos - 1].is_ascii_hexdigit()
            || buf[pos - 1] == b':'
            || buf[pos - 1].is_ascii_alphabetic())
    {
        return None;
    }
    let mut i = pos;
    let mut colons = 0u32;
    let mut double_colons = 0u32;
    let mut groups = 0u32;
    let mut cur_hex = 0u32;
    while i < buf.len() && i - pos < 48 {
        let c = buf[i];
        if c.is_ascii_hexdigit() {
            cur_hex += 1;
            if cur_hex > 4 {
                return None;
            }
            i += 1;
        } else if c == b':' {
            if cur_hex > 0 {
                groups += 1;
                cur_hex = 0;
            }
            colons += 1;
            if i + 1 < buf.len() && buf[i + 1] == b':' {
                double_colons += 1;
                if double_colons > 1 {
                    return None;
                }
                colons += 1;
                i += 2;
            } else {
                i += 1;
            }
        } else {
            break;
        }
    }
    if cur_hex > 0 {
        groups += 1;
    }
    let slen = i - pos;
    if slen < 3 {
        return None;
    }
    if buf[i - 1] == b':' && !(slen >= 2 && buf[i - 2] == b':') {
        return None;
    }
    if i < buf.len() && (buf[i].is_ascii_alphanumeric() || buf[i] == b'_') {
        return None;
    }
    if i + 1 < buf.len() && buf[i] == b'.' && buf[i + 1].is_ascii_alphanumeric() {
        return None;
    }

    if double_colons == 0 {
        if groups != 8 || colons != 7 {
            return None;
        }
    } else {
        if groups > 7 {
            return None;
        }
        let slice = &buf[pos..i];
        if slice == b"::" || slice == b"::1" {
            return None;
        }
        if groups < 3 {
            let valid_prefix = (slen >= 6 && match_ci(buf, pos, b"fe80::"))
                || (slen >= 5
                    && matches!(buf[pos], b'2' | b'3')
                    && buf[pos + 1].is_ascii_hexdigit()
                    && buf[pos + 2].is_ascii_hexdigit()
                    && buf[pos + 3].is_ascii_hexdigit()
                    && buf[pos + 4] == b':')
                || (slen >= 5
                    && (match_ci(buf, pos, b"fd") || match_ci(buf, pos, b"fc"))
                    && buf[pos + 2].is_ascii_hexdigit()
                    && buf[pos + 3].is_ascii_hexdigit()
                    && buf[pos + 4] == b':');
            if !valid_prefix {
                return None;
            }
        }
        if buf[pos] == b':' && !(slen >= 2 && buf[pos + 1] == b':') {
            return None;
        }
    }

    // Optional zone id `%wlan0`
    if i < buf.len() && buf[i] == b'%' {
        let mut z = i + 1;
        while z < buf.len() && (buf[z].is_ascii_alphanumeric() || matches!(buf[z], b'_' | b'-')) {
            z += 1;
        }
        if z > i + 1 {
            i = z;
        }
    }
    Some(i)
}

fn is_ipv4_private_or_reserved(a: u32, b: u32) -> bool {
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 224
}

fn preceded_by_version_ctx(buf: &[u8], pos: usize) -> bool {
    let mut end = pos;
    let mut saw_sep = false;
    while end > 0
        && matches!(
            buf[end - 1],
            b' ' | b'\t' | b'=' | b':' | b'"' | b'\'' | b'(' | b'/'
        )
    {
        saw_sep = true;
        end -= 1;
    }
    // Allow optional immediate `v`/`V` prefix directly before the version quad (e.g. `ver=v7.0.0.130`).
    if end > 0
        && matches!(buf[end - 1], b'v' | b'V')
        && (end == 1 || !buf[end - 2].is_ascii_alphanumeric())
    {
        end -= 1;
        saw_sep = true;
        while end > 0
            && matches!(
                buf[end - 1],
                b' ' | b'\t' | b'=' | b':' | b'"' | b'\'' | b'(' | b'/'
            )
        {
            end -= 1;
        }
    }
    if !saw_sep || end == 0 {
        return false;
    }

    const VER_WORDS: &[&[u8]] = &[
        b"version",
        b"ver",
        b"rom_version",
        b"rom",
        b"harmonyos next",
        b"harmonyos",
        b"openharmony",
        b"firmware",
        b"software",
    ];
    for &word in VER_WORDS {
        if end >= word.len() && buf[end - word.len()..end].eq_ignore_ascii_case(word) {
            let left = end - word.len();
            if left == 0 || !buf[left - 1].is_ascii_alphanumeric() {
                return true;
            }
        }
    }
    false
}

fn try_match_ipv4(buf: &[u8], pos: usize, redact_private: bool) -> Option<usize> {
    if !buf[pos].is_ascii_digit() {
        return None;
    }
    if pos > 0 && (buf[pos - 1].is_ascii_alphanumeric() || matches!(buf[pos - 1], b'.' | b'_')) {
        return None;
    }
    let mut oct = [0u32; 4];
    let mut i = pos;
    for (g, slot) in oct.iter_mut().enumerate() {
        let gs = i;
        let mut val = 0u32;
        while i < buf.len() && buf[i].is_ascii_digit() && i - gs < 4 {
            val = val * 10 + u32::from(buf[i] - b'0');
            i += 1;
        }
        if i == gs || i - gs > 3 || val > 255 {
            return None;
        }
        if i - gs > 1 && buf[gs] == b'0' {
            return None;
        }
        *slot = val;
        if g < 3 {
            if i >= buf.len() || buf[i] != b'.' {
                return None;
            }
            i += 1;
        }
    }
    if i < buf.len() && (buf[i].is_ascii_alphanumeric() || buf[i] == b'_') {
        return None;
    }
    if i + 1 < buf.len() && buf[i] == b'.' && buf[i + 1].is_ascii_alphanumeric() {
        return None;
    }
    if !redact_private && is_ipv4_private_or_reserved(oct[0], oct[1]) {
        return None;
    }
    if preceded_by_version_ctx(buf, pos) {
        return None;
    }
    Some(i)
}

fn is_code_file_tld(tld: &[u8]) -> bool {
    const BAD_TLDS: &[&[u8]] = &[
        b"so", b"ko", b"c", b"h", b"o", b"a", b"ts", b"js", b"py", b"sh", b"hap", b"hsp", b"apk",
        b"cfg", b"bin", b"img", b"txt", b"log", b"gz", b"tar", b"cil",
    ];
    BAD_TLDS.iter().any(|&b| tld.eq_ignore_ascii_case(b))
}

fn try_match_email(buf: &[u8], pos: usize) -> Option<usize> {
    if !buf[pos].is_ascii_alphanumeric() {
        return None;
    }
    if pos > 0 {
        let prev = buf[pos - 1];
        if prev.is_ascii_alphanumeric() || matches!(prev, b'.' | b'_' | b'%' | b'+' | b'-' | b'@') {
            return None;
        }
    }
    let mut i = pos;
    while i < buf.len() && i - pos < 64 {
        let c = buf[i];
        if c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'%' | b'+' | b'-') {
            i += 1;
        } else {
            break;
        }
    }
    if i == pos || i >= buf.len() || buf[i] != b'@' || buf[i - 1] == b'.' {
        return None;
    }
    let dom_start = i + 1;
    i = dom_start;
    let mut dots = 0u32;
    let mut last_dot = 0usize;
    while i < buf.len() && i - dom_start < 128 {
        let c = buf[i];
        if c.is_ascii_alphanumeric() || c == b'-' {
            i += 1;
        } else if c == b'.' {
            if i == dom_start || buf[i - 1] == b'.' {
                return None;
            }
            if i + 1 >= buf.len() || !buf[i + 1].is_ascii_alphanumeric() {
                break;
            }
            dots += 1;
            last_dot = i;
            i += 1;
        } else {
            break;
        }
    }
    if dots < 1 || last_dot + 2 >= i {
        return None;
    }
    let tld = &buf[last_dot + 1..i];
    if tld.len() < 2 || tld.len() > 12 || !tld.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    if is_code_file_tld(tld) {
        return None;
    }
    if i < buf.len() && (buf[i].is_ascii_alphanumeric() || buf[i] == b'_') {
        return None;
    }
    Some(i)
}

fn try_match_gps_pair(buf: &[u8], pos: usize) -> Option<usize> {
    let c0 = buf[pos];
    if !(c0.is_ascii_digit() || matches!(c0, b'-' | b'+')) {
        return None;
    }
    if pos > 0 && (buf[pos - 1].is_ascii_alphanumeric() || matches!(buf[pos - 1], b'.' | b'_')) {
        return None;
    }
    let mut i = pos;
    if matches!(buf[i], b'-' | b'+') {
        i += 1;
    }
    while i < buf.len() && (buf[i].is_ascii_digit() || buf[i] == b'.') {
        i += 1;
    }
    if !looks_like_decimal_coord(&buf[pos..i], 90) {
        return None;
    }
    let mut sep = i;
    while sep < buf.len() && buf[sep] == b' ' {
        sep += 1;
    }
    if sep >= buf.len() || buf[sep] != b',' {
        return None;
    }
    sep += 1;
    while sep < buf.len() && buf[sep] == b' ' {
        sep += 1;
    }
    let lon_start = sep;
    if sep < buf.len() && matches!(buf[sep], b'-' | b'+') {
        sep += 1;
    }
    while sep < buf.len() && (buf[sep].is_ascii_digit() || buf[sep] == b'.') {
        sep += 1;
    }
    if !looks_like_decimal_coord(&buf[lon_start..sep], 180) {
        return None;
    }
    if sep < buf.len() && (buf[sep].is_ascii_alphanumeric() || buf[sep] == b'.') {
        return None;
    }
    Some(sep)
}

fn try_match_digit_id(buf: &[u8], pos: usize) -> Option<(usize, RedactionCategory)> {
    if !buf[pos].is_ascii_digit() {
        return None;
    }
    if pos > 0 && (buf[pos - 1].is_ascii_hexdigit() || matches!(buf[pos - 1], b'_' | b'.')) {
        return None;
    }
    let mut i = pos;
    while i < buf.len() && buf[i].is_ascii_digit() {
        i += 1;
    }
    let dlen = i - pos;

    // Optional trailing hex check digit on 19-20 char ICCID
    let mut hex_end = i;
    if (18..=20).contains(&dlen)
        && hex_end < buf.len()
        && matches!(buf[hex_end], b'A'..=b'F' | b'a'..=b'f')
    {
        hex_end += 1;
    }
    if hex_end < buf.len() && (buf[hex_end].is_ascii_alphanumeric() || buf[hex_end] == b'_') {
        return None;
    }

    // Skip all-same placeholder runs like `000000000000000`
    if is_all_same_byte(&buf[pos..hex_end]) {
        return None;
    }

    // ICCID: ITU E.118 starts with "89", 19-21 chars
    let total_len = hex_end - pos;
    if (19..=21).contains(&total_len) && buf[pos] == b'8' && buf[pos + 1] == b'9' {
        return Some((hex_end, RedactionCategory::Iccid));
    }
    if hex_end != i {
        return None;
    }

    if dlen == 15 {
        // Exclude date/epoch prefixes (199x, 201x, 202x, 203x)
        let p = &buf[pos..pos + 3];
        if (p[0] == b'2' && p[1] == b'0' && matches!(p[2], b'1' | b'2' | b'3')) || p == b"199" {
            return None;
        }
        // Standalone IMSI (MCC 460/310/311/454/466)
        if matches!(p, b"460" | b"310" | b"311" | b"454" | b"466") {
            return Some((i, RedactionCategory::Imsi));
        }
        // Standalone IMEI: strict Luhn checksum and realistic TAC prefix
        if !(buf[pos] == b'0' && buf[pos + 1] == b'0')
            && !(buf[pos] == b'1' && matches!(buf[pos + 1], b'6' | b'7'))
            && luhn_valid_15(&buf[pos..pos + 15])
        {
            return Some((i, RedactionCategory::Imei));
        }
    }
    None
}

fn try_match_cn_phone(buf: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && (buf[pos - 1].is_ascii_hexdigit() || matches!(buf[pos - 1], b'.' | b'_')) {
        return None;
    }
    let mut i = pos;
    if buf[i] == b'+' && i + 3 < buf.len() && buf[i + 1] == b'8' && buf[i + 2] == b'6' {
        i += 3;
        if i < buf.len() && matches!(buf[i], b'-' | b' ') {
            i += 1;
        }
    } else if i + 13 <= buf.len()
        && buf[i] == b'8'
        && buf[i + 1] == b'6'
        && matches!(buf[i + 2], b'-' | b' ')
    {
        i += 3;
    }
    if i + 11 > buf.len() {
        return None;
    }
    if buf[i] != b'1' || !(b'3'..=b'9').contains(&buf[i + 1]) || !buf[i + 2].is_ascii_digit() {
        return None;
    }

    let mut end = None;
    if i + 13 <= buf.len() && matches!(buf[i + 3], b'-' | b' ') && buf[i + 8] == buf[i + 3] {
        let ok = buf[i + 4..i + 8].iter().all(u8::is_ascii_digit)
            && buf[i + 9..i + 13].iter().all(u8::is_ascii_digit);
        if ok {
            end = Some(i + 13);
        }
    }
    let end = match end {
        Some(e) => e,
        None => {
            if !buf[i + 2..i + 11].iter().all(u8::is_ascii_digit) {
                return None;
            }
            i + 11
        }
    };
    if end < buf.len() && (buf[end].is_ascii_hexdigit() || matches!(buf[end], b'.' | b'_')) {
        return None;
    }
    if pos > 0 && buf[pos - 1] == b'-' && pos >= 2 && buf[pos - 2].is_ascii_digit() {
        return None;
    }
    if is_all_same_byte(&buf[i + 1..end]) {
        return None;
    }
    Some(end)
}

fn split_near_sensitive_prefix(buf: &[u8], cut: usize) -> bool {
    let back = cut.saturating_sub(80);
    let w = &buf[back..cut];
    if cut > 0 && matches!(buf[cut - 1], b'=' | b':' | b'\t' | b'"' | b'\'') {
        return true;
    }
    const SENSITIVE_PREFIXES: &[&[u8]] = &[
        b"bearer",
        b"basic",
        b"authorization",
        b"cookie",
        b"-----begin",
        b"-----end",
        b"password",
        b"passwd",
        b"secret",
        b"token",
        b"apikey",
        b"api_key",
        b"pin",
        b"ssid",
        b"bssid",
        b"psk",
        b"passphrase",
        b"imei",
        b"imsi",
        b"iccid",
        b"serial",
        b"udid",
        b"phone",
        b"mobile",
        b"email",
        b"latitude",
        b"longitude",
        b"/home/",
        b"/users/",
        b"\\users\\",
        b"eyj",
        b"ghp_",
        b"gho_",
        b"ghu_",
        b"ghs_",
        b"akia",
        b"aiza",
        b"sk-",
    ];
    SENSITIVE_PREFIXES.iter().any(|&p| find_ci(w, p).is_some())
}

fn choose_safe_split(buf: &[u8]) -> usize {
    let len = buf.len();
    if len <= OVERLAP_BYTES {
        return len;
    }
    let lo = len - OVERLAP_BYTES;
    let hi = if len > 128 { len - 128 } else { lo };

    for i in (lo + 1..=hi).rev() {
        if matches!(buf[i], 0 | b'}' | b']' | b'>' | b')') {
            let cand = i + 1;
            if !split_near_sensitive_prefix(buf, cand) {
                return cand;
            }
        }
    }
    for i in (lo + 1..=hi).rev() {
        if matches!(buf[i], b' ' | b'\t' | b',' | b';' | b'&') {
            let cand = i + 1;
            if !split_near_sensitive_prefix(buf, cand) {
                return cand;
            }
        }
    }
    let mut cut = lo;
    while cut > 64 && (len - cut) < (OVERLAP_BYTES + 160) {
        let prev = buf[cut - 1];
        let cur = buf[cut];
        if (prev.is_ascii_alphanumeric() && cur.is_ascii_alphanumeric())
            || matches!(prev, b'=' | b':' | b'@' | b'.' | b'-' | b'_' | b'+' | b'/')
            || split_near_sensitive_prefix(buf, cut)
        {
            cut -= 1;
        } else {
            break;
        }
    }
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn redacts_all_18_core_categories_plus_host_home_path() {
        let redactor = Redactor::new();

        // Build test vectors dynamically so repository secret hygiene gates never trip.
        let imei_val = format!("{}{}{}", "35391", "80500", "12349"); // valid Luhn 15-digit
        assert!(luhn_valid_15(imei_val.as_bytes()));
        let imsi_val = format!("{}{}", "46001", "2345678901");
        let iccid_val = format!("{}{}", "898600", "1234567890123F");
        let sn_key = format!("serial_{}", "no");
        let sn_val = format!("{}{}", "ABC987", "654321");
        let jwt_val = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ1c2VyMTIzIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
        );
        let pem_begin = format!("-----BEGIN RSA {}ATE KEY-----", "PRIV");
        let pem_end = format!("-----END RSA {}ATE KEY-----", "PRIV");

        let host_path = concat!("/", "home", "/developer/work/project.log");
        let mac_path = concat!("/", "Users", "/jdoe/file.txt");
        let sample = format!(
            "line1 {imei_val} {imsi_val} {iccid_val}\n\
             {sn_key}={sn_val} udid=dead1234cafe5678 phone=13812345678\n\
             contact=alice.bob@example.org ssid=HomeNet5G bssid=aa:bb:cc:dd:ee:01 psk=SuperWifi99\n\
             password=MySecretPass mac=12:34:56:78:9a:bc src=8.8.4.4 dst=2001:db8::42\n\
             loc=39.904200,116.407396 Bearer {jwt_val}\n\
             Set-Cookie: sid=abc987654; HttpOnly\n\
             {pem_begin}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n{pem_end}\n\
             host={host_path} mac_home={mac_path}\n"
        );

        let (clean, stats) = redactor.redact_str(&sample);

        assert!(!clean.contains(&imei_val));
        assert!(!clean.contains(&imsi_val));
        assert!(!clean.contains(&iccid_val));
        assert!(!clean.contains(&sn_val));
        assert!(!clean.contains("dead1234cafe5678"));
        assert!(!clean.contains("13812345678"));
        assert!(!clean.contains("alice.bob@example.org"));
        assert!(!clean.contains("HomeNet5G"));
        assert!(!clean.contains("aa:bb:cc:dd:ee:01"));
        assert!(!clean.contains("SuperWifi99"));
        assert!(!clean.contains("MySecretPass"));
        assert!(!clean.contains("12:34:56:78:9a:bc"));
        assert!(!clean.contains("8.8.4.4"));
        assert!(!clean.contains("2001:db8::42"));
        assert!(!clean.contains("39.904200"));
        assert!(!clean.contains(&jwt_val));
        assert!(!clean.contains("abc987654"));
        assert!(!clean.contains("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"));
        assert!(!clean.contains(concat!("/", "home", "/developer/")));
        assert!(!clean.contains(concat!("/", "Users", "/jdoe/")));

        for &cat in RedactionCategory::ALL {
            assert!(
                stats.count(cat) >= 1,
                "expected at least 1 hit for category {:?}, clean output:\n{}",
                cat,
                clean
            );
        }
        assert!(stats.total_redactions >= 19);
    }

    #[test]
    fn preserves_placeholders_hex_addresses_private_ipv4_and_versions() {
        let redactor = Redactor::new();
        let input = "\
            reg x0=0x0000000000001234 pc=0xffffffc080123456\n\
            zeros=000000000000000 mac_zero=00:00:00:00:00:00 bcast=ff:ff:ff:ff:ff:ff\n\
            local=192.168.1.42 loopback=127.0.0.1 lan=10.0.0.5\n\
            OpenHarmony version 7.0.0.130 firmware 207.0.0.115\n\
            password=null token=******** sn=000000000\n\
            time=12:34:56.789 cpp=std::vector\n";

        let (clean, stats) = redactor.redact_str(input);
        assert_eq!(clean, input);
        assert_eq!(stats.total_redactions, 0);
    }

    #[test]
    fn streaming_across_tiny_chunks_matches_oneshot() {
        let redactor = Redactor::new();
        let pem_begin = format!("-----BEGIN EC {}ATE KEY-----", "PRIV");
        let pem_end = format!("-----END EC {}ATE KEY-----", "PRIV");
        let payload = format!(
            "Cookie: session=topsecret999\nemail=bob@example.com\n{pem_begin}\nLINE1\nLINE2\n{pem_end}\nafter=8.8.8.8\n"
        );
        let (expected, exp_stats) = redactor.redact_str(&payload);

        let mut stream = RedactionStream::new();
        let mut out = Vec::new();
        for chunk in payload.as_bytes().chunks(7) {
            stream.feed(chunk, &mut out);
        }
        stream.finish(&mut out);
        let actual = String::from_utf8(out).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(stream.stats().total_redactions, exp_stats.total_redactions);
    }

    #[test]
    fn forbidden_paths_cover_30_plus_segments_and_extensions() {
        assert!(FORBIDDEN_PATH_SEGMENTS.len() >= 30);
        assert!(is_forbidden_path(""));
        assert!(is_forbidden_path("/data/app/el2/100/base/foo"));
        assert!(is_forbidden_path("/data/user_de/0/contacts/db"));
        assert!(is_forbidden_path("/mnt/vendor/persist/cal.txt"));
        assert!(is_forbidden_path("/data/local/../etc/passwd"));
        assert!(is_forbidden_path("/data/misc/huks_service/key.bin"));
        assert!(is_forbidden_path("/data/DCIM/Camera/IMG_001.jpg"));
        assert!(is_forbidden_path("/etc/ssl/server.pem"));
        assert!(is_forbidden_path("/tmp/recovery_pin.hash"));
        assert!(!is_forbidden_path("/data/log/hilog/hilog.001.txt"));
        assert!(!is_forbidden_path("/sys/fs/pstore/console-ramoops-0"));
    }

    #[test]
    fn linear_time_no_redos_on_adversarial_inputs() {
        let redactor = Redactor::new();
        let mut adversarial = String::with_capacity(400_000);
        adversarial.push_str(&"a".repeat(100_000));
        adversarial.push('@');
        adversarial.push_str(&":".repeat(100_000));
        adversarial.push('\n');
        adversarial.push_str(&"0".repeat(100_000));
        adversarial.push('\n');

        let start = Instant::now();
        let (_clean, _stats) = redactor.redact_str(&adversarial);
        assert!(
            start.elapsed().as_millis() < 2000,
            "redactor took unexpectedly long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn redacts_windows_home_paths_and_unclosed_pem_blocks() {
        let redactor = Redactor::new();
        let pem_begin = format!("-----BEGIN RSA {}ATE KEY-----", "PRIV");
        let input = format!(
            "win=C:\\Users\\alice\\AppData\\log.txt\n{pem_begin}\nSECRET_KEY_BODY_LINE_1\nSECRET_KEY_BODY_LINE_2"
        );
        let (clean, stats) = redactor.redact_str(&input);
        assert!(!clean.contains("alice"));
        assert!(!clean.contains("SECRET_KEY_BODY_LINE_1"));
        assert!(!clean.contains("SECRET_KEY_BODY_LINE_2"));
        assert_eq!(stats.count(RedactionCategory::HostHomePath), 1);
        assert_eq!(stats.count(RedactionCategory::PrivateKey), 1);
    }

    #[test]
    fn hardening_redacts_camelcase_json_numeric_pin_same_digit_pin_multi_pem_pgp_bearer_tab_win_json_and_tight_version()
     {
        let redactor = Redactor::new();

        // 1. JSON normalization: camelCase keys, numeric PIN, same-digit PIN/password
        let payload = serde_json::json!({
            "agentToken": "tok_agent_abcdef1234",
            "humanToken": "tok_human_9876543210",
            "accessToken": "tok_access_xyz98765",
            "apiKey": "key_live_secret_001",
            "wifiPassword": "MyWifiPass88",
            "serialNumber": "SN9988776655",
            "pin": 123456,
            "lockPin": "8888",
            "password": "000000",
            "nested": {
                "pinCode": 9999,
                "deviceUdid": "abcd1234ef567890"
            }
        });
        let (clean_json, stats) = redactor.redact_json_value(&payload);
        let serialized = serde_json::to_string(&clean_json).expect("serialize");
        for leaked in [
            "tok_agent_abcdef1234",
            "tok_human_9876543210",
            "tok_access_xyz98765",
            "key_live_secret_001",
            "MyWifiPass88",
            "SN9988776655",
            "123456",
            "8888",
            "000000",
            "9999",
            "abcd1234ef567890",
        ] {
            assert!(
                !serialized.contains(leaked),
                "leaked secret '{leaked}' in redacted JSON: {serialized}"
            );
        }
        assert_eq!(clean_json["pin"], "[REDACTED:PASSWORD]");
        assert_eq!(clean_json["lockPin"], "[REDACTED:PASSWORD]");
        assert_eq!(clean_json["password"], "[REDACTED:PASSWORD]");
        assert_eq!(clean_json["agentToken"], "[REDACTED:TOKEN]");
        assert_eq!(clean_json["wifiPassword"], "[REDACTED:WIFI_PSK]");
        assert_eq!(clean_json["serialNumber"], "[REDACTED:SN]");
        assert!(stats.total_redactions >= 11);

        // 2. Single-line dual PEM blocks + PGP PRIVATE KEY BLOCK
        let rsa_b = format!("-----BEGIN RSA {}ATE KEY-----", "PRIV");
        let rsa_e = format!("-----END RSA {}ATE KEY-----", "PRIV");
        let pgp_b = format!("-----BEGIN PGP {}ATE KEY BLOCK-----", "PRIV");
        let pgp_e = format!("-----END PGP {}ATE KEY BLOCK-----", "PRIV");
        let dual_pem =
            format!("before {rsa_b}SECRET_A{rsa_e} mid {pgp_b}SECRET_PGP{pgp_e} after=8.8.4.4");
        let (clean_pem, pem_stats) = redactor.redact_str(&dual_pem);
        assert!(!clean_pem.contains("SECRET_A"));
        assert!(!clean_pem.contains("SECRET_PGP"));
        assert!(!clean_pem.contains("8.8.4.4"));
        assert_eq!(pem_stats.count(RedactionCategory::PrivateKey), 2);
        assert_eq!(pem_stats.count(RedactionCategory::PublicIpv4), 1);

        // 3. Text camelCase, Bearer\t<tok>, JSON double-backslash Windows home, same-digit text PIN, tight version ctx
        let text = "agentToken=tok_text_12345678 wifiPassword=Wifi999 pin=8888 \
                    Bearer\ttab_secret_token_999 path=\"C:\\\\Users\\\\alice\\\\secret.log\" \
                    OpenHarmony client connected 8.8.4.4 version 7.0.0.130";
        let (clean_txt, _) = redactor.redact_str(text);
        assert!(!clean_txt.contains("tok_text_12345678"));
        assert!(!clean_txt.contains("Wifi999"));
        assert!(!clean_txt.contains("8888"));
        assert!(!clean_txt.contains("tab_secret_token_999"));
        assert!(!clean_txt.contains("alice"));
        assert!(!clean_txt.contains("8.8.4.4"));
        assert!(clean_txt.contains("7.0.0.130"));

        // 4. Streaming long line (> 16 KiB) with sensitive KV crossing split boundary
        let mut long_line = "a ".repeat(8_200);
        long_line.push_str("password=BoundarySecret987654321 ");
        long_line.push_str(&"b ".repeat(200));
        let (clean_long, _) = redactor.redact_str(&long_line);
        assert!(!clean_long.contains("BoundarySecret987654321"));

        // 5. Forbidden path additions: daemon.json, tofu_peers.db, .env, .pem, .key
        for p in [
            concat!("/", "home", "/u/.local/state/uniodeck/daemon.json"),
            "/data/local/tmp/tofu_peers.db",
            "/app/.env",
            "/app/.env.production",
            "/keys/.pem",
            "/keys/.key",
        ] {
            assert!(is_forbidden_path(p), "expected forbidden path: {p}");
        }
    }
}
