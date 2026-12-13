//! Fail-closed subset for a single approved vertical slot. Never scan prose or
//! non-current rows for a principal. Other profiles need separate approval.
use super::{MAX_REGISTRY_FILE_BYTES, ParsedLease, parse_registry_markdown, split_markdown_row};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    io::Read,
    os::{
        fd::FromRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};

#[derive(PartialEq, Eq)]
pub(crate) struct Slot {
    pub holder: String,
    pub terms: Terms,
    pub digest: [u8; 32],
    pub stamp: OriginalVersion,
}

fn open_original(path: &Path) -> Option<File> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let name = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: open_how consists of integer fields. All remaining fields must
    // be zero. Both pointers are valid for the entire synchronous syscall.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: arguments have the Linux openat2 ABI and the kernel copies the
    // struct before returning. No fallback on unsupported kernels.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            name.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: successful openat2 returned a newly owned file descriptor.
    Some(unsafe { File::from_raw_fd(fd as i32) })
}

/// Capture from the already open descriptor during the controller's
/// authenticated readback. A matching digest alone cannot detect inode swaps.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OriginalVersion(u64, u64, i64, i64, u64);
impl OriginalVersion {
    pub fn from_metadata(m: &std::fs::Metadata) -> Option<Self> {
        (m.is_file() && m.nlink() == 1 && m.len() <= MAX_REGISTRY_FILE_BYTES).then_some(Self(
            m.dev(),
            m.ino(),
            m.ctime(),
            m.ctime_nsec(),
            m.len(),
        ))
    }
}
fn stamp(f: &File) -> Option<OriginalVersion> {
    OriginalVersion::from_metadata(&f.metadata().ok()?)
}

pub(crate) fn read_slot(path: &Path) -> Option<Slot> {
    let file = open_original(path)?;
    let before = stamp(&file)?;
    let mut raw = String::new();
    (&file)
        .take(MAX_REGISTRY_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 != before.4 || raw.contains('\0') {
        return None;
    }
    let (holder, terms) = current(&raw)?;
    let digest = Sha256::digest(raw.as_bytes()).into();
    if stamp(&file)? != before || stamp(&open_original(path)?)? != before {
        return None;
    }
    Some(Slot {
        holder,
        terms,
        digest,
        stamp: before,
    })
}

#[derive(PartialEq, Eq)]
pub(crate) struct Terms {
    pub task: String,
    pub resource: String,
    pub window: (u64, u64),
    pub allowed: String,
    pub recovery: String,
    pub handback: String,
}

fn timestamp(raw: &str) -> Option<u64> {
    let ts = chrono::DateTime::parse_from_rfc3339(raw).ok()?;
    if ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true) != raw
        || !raw.ends_with('Z')
        || ts.timestamp_subsec_nanos() != 0
    {
        return None;
    }
    ts.timestamp_millis().try_into().ok()
}

fn terms(raw: &str) -> Option<Terms> {
    let body = raw.strip_prefix("**`LOCKED`（")?.strip_suffix("）**")?;
    let mut parts = body.split('；');
    let mut value = |prefix: &str| {
        let v = parts.next()?.strip_prefix(prefix)?;
        (!v.is_empty()
            && v.trim() == v
            && !v.contains(['=', '；', '|', '`', '*', '（', '）'])
            && !v.chars().any(char::is_control))
        .then_some(v)
    };
    let task = value("事项=")?;
    let resource = value("资源=")?;
    let (start, end) = value("窗口=")?
        .strip_prefix('[')?
        .strip_suffix(')')?
        .split_once(',')?;
    let window = (timestamp(start)?, timestamp(end)?);
    let allowed = value("允许=")?;
    let recovery = value("恢复=")?;
    let handback = value("归还=")?;
    if parts.next().is_some()
        || window.0 >= window.1
        || !task.bytes().all(|b| b.is_ascii_digit())
        || !super::valid_part(resource)
        || allowed != "telemetry"
    {
        return None;
    }
    Some(Terms {
        task: task.into(),
        resource: resource.into(),
        window,
        allowed: allowed.into(),
        recovery: recovery.into(),
        handback: handback.into(),
    })
}

// The managed reader accepts one versioned shape. Never extract a
// convenient first table from an otherwise unclassified Markdown document.
fn session(cell: &str) -> Option<&str> {
    let raw = cell.strip_prefix('`')?.strip_suffix('`')?;
    let id = raw.strip_prefix("orca_session_id:")?;
    let uuid = uuid::Uuid::parse_str(id).ok()?;
    (!uuid.is_nil() && uuid.to_string() == id).then_some(raw)
}

fn maintenance(text: &str) -> bool {
    // A fragment belongs to a link destination, never to a heading.
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('#') {
        let Some((_, url)) = before.rsplit_once("](") else {
            return false;
        };
        let Some((fragment, next)) = after.split_once(')') else {
            return false;
        };
        if !url.starts_with("https://")
            || url.len() <= 8
            || fragment.is_empty()
            || url
                .chars()
                .chain(fragment.chars())
                .any(|c| c.is_whitespace() || "()<>#".contains(c))
        {
            return false;
        }
        rest = next;
    }
    true
}

// The list profile has no authority-bearing fields after section one.
// Accept only this ordered grammar; never try a second profile on failure.
fn historical_text(s: &str) -> Option<()> {
    if !descriptive(s)
        || s.is_empty()
        || s.trim() != s
        || s.contains(['#', '|', '\\'])
        || s.contains("``")
        || !s.matches('`').count().is_multiple_of(2)
        || s.replace("<br>", "").contains(['<', '>'])
    {
        return None;
    }
    let compact: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && !"*`_[]".contains(*c))
        .collect();
    if [
        "唯一登记人",
        "锁状态",
        "持锁会话",
        "最近释放会话",
        "当前实机锚点",
        "冲突禁止声明",
        "独占资源租约",
        "事项=",
        "窗口=",
        "资源=",
        "允许=",
        "恢复=",
        "归还=",
        "orcasessionid:",
        "登记权交接",
        "当前现役总控会话",
        "原总控会话",
    ]
    .iter()
    .any(|word| compact.contains(*word))
    {
        return None;
    }
    // BLOCKED_BY_* is a historical status, never an independent grant.
    let upper = compact.to_ascii_uppercase().replace("BLOCKEDBY", "");
    if upper.contains("LOCKED") || upper.contains("LIVELOCK") {
        return None;
    }
    // The only lease annotation in the approved history examples is IDLE.
    for (i, key) in upper.match_indices("DEVICELEASE") {
        let rest = upper[i + key.len()..].strip_prefix("=IDLE")?;
        if rest.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return None;
        }
    }
    Some(())
}

// Only a backslash-escaped pipe or a pipe inside a complete single-backtick
// span is cell data. Reject malformed escapes and ambiguous multi-backticks.
fn history_cells(line: &str) -> Option<Vec<String>> {
    let mut chars = line.strip_prefix('|')?.strip_suffix('|')?.chars();
    let mut code = false;
    let mut cell = String::new();
    let mut cells = Vec::new();
    if line.contains("``") {
        return None;
    }
    while let Some(c) = chars.next() {
        match c {
            '`' => {
                code = !code;
                cell.push(c);
            }
            '\\' => {
                if chars.next()? != '|' {
                    return None;
                }
                cell.push('¦');
            }
            '|' if !code => cells.push(std::mem::take(&mut cell)),
            '|' => cell.push('¦'),
            _ => cell.push(c),
        }
    }
    if code {
        return None;
    }
    cells.push(cell);
    Some(cells)
}

fn historical_table<'a>(
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
    header: &str,
    lock: Option<usize>,
) -> Option<()> {
    if lines.next()? != header {
        return None;
    }
    let width = history_cells(header)?.len();
    let sep = history_cells(lines.next()?)?;
    if sep.len() != width || sep.iter().any(|s| s.trim() != "---") {
        return None;
    }
    let mut any = false;
    while let Some(line) = lines.next_if(|s| s.starts_with('|')) {
        let cells = history_cells(line)?;
        if cells.len() != width {
            return None;
        }
        for (i, raw) in cells.iter().enumerate() {
            let value = raw.trim();
            if value == "---" || value.starts_with(['>', '#']) {
                return None;
            }
            historical_text(value)?;
            if Some(i) == lock && !matches!(value, "IDLE" | "NO_LOCK" | "`IDLE`" | "`NO_LOCK`") {
                return None;
            }
        }
        any = true;
    }
    any.then_some(())
}

fn listed_history<'a>(
    mut lines: std::iter::Peekable<impl Iterator<Item = &'a str>>,
    holder: &str,
) -> Option<()> {
    historical_text(lines.next()?.strip_prefix("- **当前现役总控会话**：")?)?;
    let reg = lines.next()?.strip_prefix("- **唯一登记人**：")?;
    let (prefix, rest) = reg.split_once('（')?;
    historical_text(prefix)?;
    let (raw, description) = rest.split_once("）。")?;
    if session(raw)? == holder {
        return None;
    }
    historical_text(description)?;
    historical_text(lines.next()?.strip_prefix("- **登记权交接**：")?)?;
    let term = lines
        .next()?
        .strip_prefix("**第 ")?
        .strip_suffix(" 任交接前记录（仅供追溯）**")?;
    if term.parse::<u64>().ok()? == 0 || !term.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    for key in ["原总控会话", "常驻模型配置", "协同决策模式"] {
        historical_text(lines.next()?.strip_prefix(&format!("- **{key}**："))?)?;
    }
    if lines.next()? != "### 总控换届历史" {
        return None;
    }
    historical_table(
        &mut lines,
        "| 届次 | 总控 `conversationId` | 模型配置 | 在位时段 | 换届原因与核心产出摘要 |",
        None,
    )?;
    if lines.next()? != "---" || lines.next()? != "## 三、活跃 / 挂起专职会话台账" {
        return None;
    }
    historical_text(lines.next()?.strip_prefix("> ")?)?;
    if lines.next()? != ">" {
        return None;
    }
    historical_text(lines.next()?.strip_prefix("> ")?)?;
    historical_table(
        &mut lines,
        "| 会话链接与 ID | 任务编号 / 主题 | 推荐/当前模型 | 真机锁 | 当前状态 | 证据基准 / 工作目录与日志回查路径 |",
        Some(3),
    )?;
    if lines.next()? != "---" || lines.next()? != "## 四、近期已归档里程碑会话索引" {
        return None;
    }
    historical_table(
        &mut lines,
        "| 会话链接与 ID | 负责里程碑 / 范围 | 真机锁状态 | 关键成果与交接锚点 |",
        Some(2),
    )?;
    if lines.next()? != "---"
        || lines.next()? != "## 五、`S1..S7` 队列当前调度快照（对照 `research/STATUS-MATRIX.md`）"
    {
        return None;
    }
    historical_table(
        &mut lines,
        "| 编号 | 攻关子系统与核心问题 | 调度状态 | 建议路线与模型（供新总控接手即用） |",
        None,
    )?;
    lines.next().is_none().then_some(())
}

fn history<'a>(lines: impl Iterator<Item = &'a str>, holder: &str) -> Option<()> {
    let mut lines = lines.peekable();
    if lines.peek()?.starts_with("- ") {
        return listed_history(lines, holder);
    }
    // The earlier two-column profile has exactly one registrar table. Its identity is never
    // used as the executor or the authority for the current reservation.
    if split_markdown_row(lines.next()?)? != ["字段", "当前值"]
        || split_markdown_row(lines.next()?)? != ["---", "---"]
    {
        return None;
    }
    let [label, value]: [String; 2] = split_markdown_row(lines.next()?)?.try_into().ok()?;
    if label != "唯一登记人" {
        return None;
    }
    if session(&value)? == holder {
        return None;
    }
    // Only ordered historical sections may follow. No folded headings,
    // duplicate registrar, nested quotes, code blocks or second live slot.
    let mut numbers = ["三", "四", "五", "六", "七", "八", "九", "十"].into_iter();
    let mut section = false;
    let mut content = false;
    let mut table = false;
    let mut complete_table = false;
    while let Some(line) = lines.next() {
        if line.trim() != line || line.contains(['>', '<', '\\', '&', '~']) || line.contains("```")
        {
            return None;
        }
        if let Some(heading) = line.strip_prefix("## ") {
            let (number, title) = heading.split_once('、')?;
            if number != numbers.next()?
                || !descriptive(title)
                || title.is_empty()
                || title.trim() != title
                || title.contains(['#', '|', '*', '`'])
                || title.contains("租约")
                || title.contains("总控会话")
                || section && !content
                || table && !complete_table
            {
                return None;
            }
            table = false;
            complete_table = false;
            section = true;
            content = false;
            continue;
        }
        if !section || line.contains('#') || line.starts_with(['-', '=', '*', '+']) {
            return None;
        }
        let compact: String = line
            .chars()
            .filter(|c| !c.is_whitespace() && !"*`_[]".contains(*c))
            .collect();
        if [
            "当前实机锚点",
            "最近释放会话",
            "冲突禁止声明",
            "独占资源租约",
            "唯一登记人",
            "事项=",
            "窗口=",
            "资源=",
            "允许=",
        ]
        .iter()
        .any(|key| compact.contains(key))
            || compact.replace("真机锁状态", "").contains("锁状态")
        {
            return None;
        }
        if line.contains('|') {
            // No arbitrary Markdown cells in historical tables. The only
            // supported schema cannot encode a second current lease.
            let [key, value]: [String; 2] = split_markdown_row(line)?.try_into().ok()?;
            match (key.as_str(), value.as_str()) {
                ("真机锁状态", "持锁会话") if !table => {
                    if split_markdown_row(lines.next()?)? != ["---", "---"] {
                        return None;
                    }
                    table = true
                }
                ("LOCKED" | "IDLE", who) if table => {
                    session(who)?;
                    complete_table = true;
                }
                ("真机锁状态", "IDLE" | "LOCKED") => {}
                _ => return None,
            }
        } else if !descriptive(line)
            || compact.contains("持锁会话")
            || line.contains("LOCKED")
            || line.contains("IDLE")
        {
            return None;
        }
        content = true;
    }
    (section && content && (!table || complete_table)).then_some(())
}

// Outside the two structurally parsed identity fields, prose cannot
// introduce a registrar or a prefixed executor. Old typed history rows
// are validated separately and never used as principals.
fn descriptive(s: &str) -> bool {
    let compact: String = s.chars().filter(|c| c.is_alphanumeric()).collect();
    !compact.contains("登记人") && !compact.to_ascii_lowercase().contains("orcasessionid")
}

fn current(doc: &str) -> Option<(String, Terms)> {
    if doc.lines().any(|line| {
        line.chars().any(|c| {
            c.is_control() || matches!(c,'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{feff}')
        })
    }) {
        return None;
    }
    if doc
        .lines()
        .any(|s| s.contains("<!--") || s.contains("~~~") || s.contains("```"))
    {
        return None;
    }
    if doc
        .lines()
        .take_while(|s| *s != "## 二、常驻主交流总控会话（Control Tower）")
        .any(|s| s.contains('\\'))
    {
        return None;
    }
    let mut lines = doc.lines().filter(|s| !s.trim().is_empty());
    let title = lines.next()?.strip_prefix("# ")?;
    if !descriptive(title)
        || title.is_empty()
        || title.trim() != title
        || title.contains(['#', '|', '<', '>', '`'])
        || title.contains("锁状态")
        || title.contains("LOCKED")
    {
        return None;
    }
    let mut quotes = 0;
    let mut ruled = false;
    let heading = loop {
        let line = lines.next()?;
        if line.trim_start().starts_with("## ") {
            break line;
        }
        // Allow a bounded maintenance block. No second table, commented
        // or quoted slot, nested quote, fence, HTML or alternate heading.
        if line.trim() != line
            || line.contains(['|', '<'])
            || line.contains("##")
            || line.contains("LOCKED")
            || line.contains("锁状态")
            || line.contains("独占资源租约")
            || line.contains("事项=")
            || line.contains("资源=")
            || line.contains("~~~")
            || line.contains("```")
        {
            return None;
        }
        if let Some(text) = line.strip_prefix("> ") {
            if ruled || text.contains('>') || !maintenance(text) || text.trim() != text {
                return None;
            }
            if quotes == 0 {
                let heading = text.strip_prefix("**维护规则")?.strip_suffix("**：")?;
                if !descriptive(heading) {
                    // Only a parenthesized duty is allowed here. Consume the
                    // entire clause, so no name or assignment can follow it.
                    let duty = heading.strip_prefix("（唯一登记人")?.strip_suffix('）')?;
                    if !["独占", "负责", "独立"].iter().any(|verb| {
                        matches!(duty.strip_prefix(verb), Some("写入" | "维护" | "更新"))
                    }) {
                        return None;
                    }
                }
            } else if quotes > 4 || !descriptive(text) || !text.starts_with(&format!("{quotes}. "))
            {
                return None;
            }
            quotes += 1;
            continue;
        }
        if quotes == 0 {
            return None;
        }
        if quotes > 0 {
            if ruled || line != "---" {
                return None;
            }
            ruled = true;
        }
        if line.contains('>')
            || line.contains("```")
            || line.contains("~~~")
            || line.contains("<!--")
        {
            return None;
        }
    };
    if quotes != 5 || !ruled {
        return None;
    }
    if heading != "## 一、当前独占资源租约（Device Lease — 全局唯一槽位）"
        || split_markdown_row(lines.next()?)? != ["字段", "当前值"]
        || split_markdown_row(lines.next()?)? != ["---", "---"]
    {
        return None;
    }
    let mut row = |key: &str| {
        let [k, v]: [String; 2] = split_markdown_row(lines.next()?)?.try_into().ok()?;
        (k == format!("**{key}**")
            && (key == "持锁会话" || descriptive(&v))
            && !v.is_empty()
            && !v.contains(['<', '>', '#'])
            && !v.contains("锁状态")
            && !v.contains("持锁会话"))
        .then_some(v)
    };
    let lease = terms(&row("锁状态")?)?;
    let principal = row("持锁会话")?;
    let holder = session(&principal)?;
    // Both rows are historical text only. Never derive identity or scope from either.
    row("最近释放会话")?;
    row("当前实机锚点")?;
    if row("冲突禁止声明")?
        != "未经总控显式登记授锁，任何会话严禁执行 `adb`/`hdc`/`fastboot` 或串口写指令"
        || lines.next()? != "---"
        || lines.next()? != "## 二、常驻主交流总控会话（Control Tower）"
    {
        return None;
    }
    history(lines, holder)?;
    match parse_registry_markdown(doc) {
        ParsedLease::Locked {
            holder_id: Some(id),
            device_serial: None,
            ..
        } if id == holder => Some((id, lease)),
        _ => None,
    }
}

#[cfg(test)]
mod home_format {
    use super::*;
    #[test]
    fn rejects_abbreviated_home() {
        assert!(current(include_str!("../../tests/fixtures/home_fixture.md")).is_none());
    }
    #[test]
    fn rejects_legacy() {
        assert!(current(include_str!("../../tests/fixtures/slot_fixture.md")).is_none());
    }
}

#[test]
fn r2_full() {
    let doc = include_str!("../../tests/fixtures/home_full.md");
    assert!(current(doc).is_some());
    for bad in [
        doc.replace("## 三、", "  > | **锁状态** | IDLE |\n## 三、"),
        format!("{doc}\n###  二、假槽"),
        format!("{doc}\n| [锁](x)状态 | IDLE |"),
        format!("{doc}\n| 字**段** | 当**前**值 |"),
        format!("{doc}\n##  二、常驻主交流总控会话（Control Tower）"),
        format!("{doc}\n# 标题"),
        format!("{doc}\n| **锁** 状态 | IDLE |"),
        format!("{doc}\n| `持锁会话` | forged |"),
        doc.replace("> 1.", "another heading"),
        doc.replace("# 合成资源登记示例", "# A\n# B"),
        doc.replace("> 1.", "> | **持锁会话** | fake |"),
        doc.replace("> 3.", "> ## 一、"),
        doc.replace("> 4.", "> 4. 锁状态 LOCKED"),
        doc.replace("> 4.", "> 2."),
        doc.replace("LOCKED", "IDLE"),
        doc.replace("11111111-1111-4111-8111-111111111111", "无"),
        format!("{doc}\n{doc}"),
    ] {
        assert!(current(&bad).is_none());
    }
}

#[test]
fn list_history_never_grants_a_lease() {
    let doc = include_str!("../../tests/fixtures/home_list.md");
    let (holder, terms) = current(doc).unwrap();
    assert_eq!(
        holder,
        "orca_session_id:11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(terms.resource, "SIM-1");
    assert!(current(&doc.replace('\n', "\r\n")).is_some());
    for conflict in [
        doc.replace("Device Lease = IDLE", "Device Lease = ACTIVE"),
        doc.replace("BLOCKED_BY_EXAMPLE", "LO**CKED"),
        doc.replace("历史说明", "登记权交接：伪授权"),
        doc.replace("X|403", "X|403` | `extra"),
        doc.replace("X|403", "`X|403"),
        doc.replace("锁状态**", "真机锁状态**"),
        doc.replace(
            "00000000-0000-4000-8000-000000000001",
            "11111111-1111-4111-8111-111111111111",
        ),
        doc.replace("### 总控换届历史", "## 总控换届历史"),
        doc.replace("| --- | --- | --- | --- |\n", ""),
        doc.split("## 五、").next().unwrap().to_owned(),
    ] {
        assert!(current(&conflict).is_none());
    }
}

#[test]
fn no_secondary_registrar_in_prose() {
    for doc in [
        include_str!("../../tests/fixtures/home_list.md"),
        include_str!("../../tests/fixtures/home_full.md"),
    ] {
        assert!(current(doc).is_some());
        assert!(current(&doc.replace("独占写入", "负责维护")).is_some());
        assert!(current(&doc.replace("独占写入", "独占写入：冒名")).is_none());
        for text in ["合成示例", "合成历史", "物理实测锚点", "合成资源登记示例"]
        {
            let bad = doc.replacen(text, "**唯一登记人**：另一方", 1);
            assert_ne!(doc, bad);
            assert!(current(&bad).is_none());
        }
    }
}
