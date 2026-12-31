use super::*;

#[test]
fn the_checked_in_copies_match_the_schemas() {
    let stale = stale(&workspace_root()).unwrap();
    assert!(stale.is_empty(), "regenerate with `cargo run -p nidl`: {stale:?}");
}

fn refused(text: &str) -> String {
    parse(text).expect_err("schema should be refused").message
}

#[test]
fn bad_schemas_are_refused_with_a_reason() {
    let head = "protocol p version 1;\nprefix P;\n";
    let cases = [
        ("struct S size 4 { @0 a: u32; @2 b: u16; }", "overlaps"),
        ("struct S size 4 { @0 a: u64; }", "past size"),
        ("struct S size 4 { @0 a: T; }", "declared before use"),
        ("op A = 1 {}\nop B = 1 {}", "opcode 1 used twice"),
        ("status OK = 0;\nstatus E = 0;", "used twice"),
        ("op A = 1 { request { a x: u64; a y: u64; } }", "used twice"),
        ("op A = 1 { request { r0 x: u64; } }", "not a request slot"),
        ("op A = 1 { reply { cap0 x: u64; } }", "cannot hold"),
        ("op A = 1 { request { cap0 x: frame<Nope>; } }", "no struct"),
        ("struct E size 1 { @0 b: u8; }\nstruct S size 8 { @0 a: [E; 4] count n; @4 n: u8; }", "earlier unsigned field"),
        ("struct E size 1 { @0 b: u8; }\nstruct S size 8 { @0 n: u8; @1 a: [E; 4] count n; @6 z: u8; }", "last field"),
        ("const X: u64 = tag(\"too long tag\");", "1 to 8"),
    ];
    for (body, reason) in cases {
        let message = refused(&format!("{head}{body}"));
        assert!(message.contains(reason), "{body}: {message}");
    }
    assert!(refused("prefix P;").contains("starts with `protocol`"));
}

#[test]
fn a_tag_is_its_bytes_little_endian() {
    assert_eq!(timerabi::TIMER_EP_BRAND, u32::from_le_bytes(*b"tmrs") as u64);
    assert_eq!(fs::FS_FORMAT_EXFAT, u64::from_le_bytes(*b"EXFAT\0\0\0"));
    assert_eq!(fs::FS_MEDIA_BRAND, u32::from_le_bytes(*b"fsmd") as u64);
}

#[test]
fn rust_messages_and_records_keep_the_wire_layout() {
    use timerabi::msg::SleepRequest;
    let (mut data, mut caps) = ([0; 4], [0; 4]);
    SleepRequest { tag: 7, deadline_ns: 99, notify: 0x42 }.encode(&mut data, &mut caps);
    assert_eq!(data, [timerabi::TIMER_OP_SLEEP, 7, 99, 0]);
    assert_eq!(caps, [0x42, fs::VOID_CAP, fs::VOID_CAP, fs::VOID_CAP]);
    assert_eq!(SleepRequest::decode(&data, &caps), Some(SleepRequest { tag: 7, deadline_ns: 99, notify: 0x42 }));
    data[0] = timerabi::TIMER_OP_CANCEL;
    assert_eq!(SleepRequest::decode(&data, &caps), None);

    let spec = |b, size| fs::PartitionSpec { kind: [b; 16], size };
    let frame = fs::PartitionFrame::new([9; 16], &[spec(1, 4096), spec(2, 0)]).unwrap();
    let mut bytes = [0xAA; 600];
    assert_eq!(frame.encode_into(&mut bytes), Some(96));
    assert_eq!(&bytes[..16], &[9; 16]);
    assert_eq!(&bytes[16..32], &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&bytes[32..48], &[1; 16]);
    assert_eq!(&bytes[48..56], &4096u64.to_le_bytes());
    assert_eq!(&bytes[56..64], &[0; 8]);
    assert_eq!(bytes[96], 0xAA, "nothing past the used entries is written");
    assert_eq!(fs::PartitionFrame::decode(&bytes[..96]), Some(frame));
    assert_eq!(fs::PartitionFrame::decode(&bytes[..95]), None);

    let mut empty = frame;
    empty.count = 0;
    assert_eq!(empty.encode_into(&mut bytes), None);
    empty.count = 17;
    assert_eq!(empty.encoded_len(), None);
}

/// The values both sides encode, and the C program that prints its
/// encodings one line each.
const C_PROGRAM: &str = r#"
#include <stdio.h>
#include <nomad/proto/timer.h>
#include <nomad/proto/fs.h>
#include <nomad/session.h>

static void words(const uint64_t d[4], const uint64_t c[4]) {
    for (int i = 0; i < 4; i++) printf("%llx ", (unsigned long long)d[i]);
    for (int i = 0; i < 4; i++) printf("%llx ", (unsigned long long)c[i]);
    printf("\n");
}

static void bytes(const uint8_t *b, size_t n) {
    printf("%zu ", n);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(void) {
    uint64_t d[4], c[4];
    struct nm_timer_sleep_request sleep = { .tag = 7, .deadline_ns = 99, .notify = 0x42 };
    nm_timer_sleep_request_encode(&sleep, d, c);
    words(d, c);
    struct nm_timer_sleep_request back;
    if (!nm_timer_sleep_request_decode(&back, d, c) || back.notify != 0x42) return 2;
    d[0] = NM_TIMER_OP_CANCEL;
    if (nm_timer_sleep_request_decode(&back, d, c)) return 3;

    struct nm_timer_time_now_reply now = { .tag = 5, .status = NM_TIMER_OK, .now_ns = 1234567 };
    nm_timer_time_now_reply_encode(&now, d, c);
    words(d, c);

    struct nm_fs_format_request format = { .tag = 1, .media_id = 3, .engine = NM_FS_FORMAT_EXFAT, .frame = 0x10 };
    nm_fs_format_request_encode(&format, d, c);
    words(d, c);

    uint8_t buf[NM_FS_PARTITION_FRAME_LEN];
    struct nm_fs_format_frame ff = { .partition = 3 };
    for (int i = 0; i < 16; i++) ff.uuid[i] = (uint8_t)(i + 1);
    ff.label[0] = 'U'; ff.label[1] = 'S'; ff.label[2] = 'B';
    bytes(buf, nm_fs_format_frame_encode(&ff, buf, sizeof buf));

    struct nm_fs_partition_frame pf = { .count = 2 };
    for (int i = 0; i < 16; i++) pf.disk[i] = 9;
    for (int i = 0; i < 16; i++) { pf.entries[0].kind[i] = 1; pf.entries[1].kind[i] = 2; }
    pf.entries[0].size = 4096;
    size_t n = nm_fs_partition_frame_encode(&pf, buf, sizeof buf);
    bytes(buf, n);
    struct nm_fs_partition_frame pback;
    if (!nm_fs_partition_frame_decode(&pback, buf, n) || pback.entries[0].size != 4096 || pback.count != 2) return 4;
    if (nm_fs_partition_frame_decode(&pback, buf, n - 1)) return 5;
    pf.count = 0;
    if (nm_fs_partition_frame_encode(&pf, buf, sizeof buf) != 0) return 6;
    if (nm_fs_partition_frame_encode(&pf, buf, 10) != 0) return 7;
    return 0;
}
"#;

fn rust_lines() -> Vec<String> {
    let words = |d: [u64; 4], c: [u64; 4]| d.iter().chain(&c).map(|w| format!("{w:x} ")).collect::<String>();
    let bytes = |b: &[u8]| format!("{} {}", b.len(), b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    let (mut d, mut c) = ([0; 4], [0; 4]);
    let mut out = Vec::new();
    timerabi::msg::SleepRequest { tag: 7, deadline_ns: 99, notify: 0x42 }.encode(&mut d, &mut c);
    out.push(words(d, c));
    timerabi::msg::TimeNowReply { tag: 5, status: timerabi::TIMER_OK, now_ns: 1234567 }.encode(&mut d, &mut c);
    out.push(words(d, c));
    fs::msg::FormatRequest { tag: 1, media_id: 3, engine: fs::FS_FORMAT_EXFAT, frame: 0x10 }.encode(&mut d, &mut c);
    out.push(words(d, c));

    let mut buf = [0u8; fs::PartitionFrame::LEN];
    let mut ff = fs::FormatFrame { partition: 3, ..Default::default() };
    for (i, b) in ff.uuid.iter_mut().enumerate() {
        *b = i as u8 + 1;
    }
    ff.label[..3].copy_from_slice(b"USB");
    let n = ff.encode_into(&mut buf).unwrap();
    out.push(bytes(&buf[..n]));
    let spec = |b, size| fs::PartitionSpec { kind: [b; 16], size };
    let pf = fs::PartitionFrame::new([9; 16], &[spec(1, 4096), spec(2, 0)]).unwrap();
    let n = pf.encode_into(&mut buf).unwrap();
    out.push(bytes(&buf[..n]));
    out
}

#[test]
fn the_c_headers_encode_the_same_bytes_as_rust() {
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let dir = std::env::temp_dir().join(format!("nidl-c-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("main.c");
    let binary = dir.join("main");
    std::fs::write(&source, C_PROGRAM).unwrap();
    let include = workspace_root().join("include");
    let compiled = std::process::Command::new(&cc)
        .args(["-std=c99", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-Wconversion", "-I"])
        .arg(&include)
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output();
    let compiled = match compiled {
        Ok(output) => output,
        Err(error) => {
            eprintln!("skipping: no C compiler `{cc}` ({error})");
            return;
        }
    };
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let run = std::process::Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(run.status.success(), "C self-check failed with {:?}", run.status.code());
    let c_lines: Vec<String> = String::from_utf8(run.stdout).unwrap().lines().map(str::to_string).collect();
    assert_eq!(c_lines, rust_lines());
}
