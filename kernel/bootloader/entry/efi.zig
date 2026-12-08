//! Вход загрузчика: UEFI-приложение (efi/boot/bootx64.efi на ESP).
//!
//! std.start сам экспортирует efi_main и зовёт `pub fn main`. Слои:
//! console (tee serial+EFI) -> pipeline.run -> ExitBootServices ->
//! smp.bringUp -> jump-стаб (smp.writeHandoffStub) -> __kstart.

const std = @import("std");
const uefi = std.os.uefi;
const log = @import("../core/contracts/log.zig");
const serial_mod = @import("../modules/console/serial.zig");
const efi_text_mod = @import("../modules/console/efi_text.zig");
const tee_mod = @import("../modules/console/tee.zig");
const firmware_mod = @import("../modules/firmware/uefi.zig");
const policy_mod = @import("../policy/builtin.zig");
const pipeline = @import("../core/pipeline.zig");
const smp = @import("../modules/smp/x86.zig");

const BANNER = "nomad bootloader: handoff pipeline\r\n";

/// Конвенция HHDM (сверяется с __hhdm_base ядра в pipeline).
const HHDM_BASE: u64 = 0xFFFF_8880_0000_0000;

var serial: serial_mod.Serial = .{};
var efi_text: efi_text_mod.EfiText = undefined;
var tee: tee_mod.Tee = undefined;
var fw_state: firmware_mod.Uefi = undefined;
var pol_state: policy_mod.Builtin = .{};

/// Буфер для свежей memory map перед ExitBootServices (должен пережить
/// вызов EBS — static).
var ebs_map: [64 * 1024]u8 align(8) = undefined;

const BootSource = @import("../core/bootinfo.zig").BootSource;

fn bootSource(bs: *uefi.tables.BootServices, l: log.Log) !BootSource {
    var source: BootSource = .{};
    const opts: uefi.tables.OpenProtocolArgs = .{ .get_protocol = .{ .agent = uefi.handle, .controller = null } };
    const image = (try bs.openProtocol(uefi.protocol.LoadedImage, uefi.handle, opts)) orelse return error.NoImage;
    if (image.load_options) |ptr| {
        const size = image.load_options_size;
        if (size % 2 == 0 and size / 2 <= source.args.len) {
            const units: [*]align(1) const u16 = @ptrCast(ptr);
            const line = units[0 .. size / 2];
            for (line) |unit| {
                if (unit == 0) break;
                source.args[source.args_len] = unit;
                source.args_len += 1;
            }
        } else l.write("boot: unsupported load options size\n");
    }
    const device = image.device_handle orelse return source;
    const path = bs.openProtocol(uefi.protocol.DevicePath, device, opts) catch return source;
    var node: *const uefi.protocol.DevicePath = path orelse return source;
    var used: usize = 0;
    while (used + 4 <= source.path.len) {
        const n = node.length;
        if (n < 4 or n > source.path.len - used) break;
        const raw: [*]const u8 = @ptrCast(node);
        @memcpy(source.path[used..][0..n], raw[0..n]);
        used += n;
        if (raw[0] == 0x7f and raw[1] == 0xff) {
            if (n == 4) source.path_len = @intCast(used);
            return source;
        }
        node = @ptrCast(raw + n);
    }
    l.write("boot: invalid or oversized device path\n");
    return source;
}

pub fn main() uefi.Error!void {
    const st = uefi.system_table;

    serial_mod.Serial.init();
    serial = .{};
    if (st.con_out) |con| {
        efi_text = .{ .con = con };
        tee = .{ .a = serial.sink(), .b = efi_text.sink() };
    } else {
        tee = .{ .a = serial.sink(), .b = serial.sink() };
    }
    const l: log.Log = tee.sink();
    l.write(BANNER);

    // Пайплайн: map -> acpi -> policy -> kernel -> modules -> paging ->
    // smp-prep -> BootInfo.
    if (st.boot_services) |bs| {
        l.print("bs={x}\n", .{@intFromPtr(bs)});
        fw_state = .{ .bs = bs, .dbg = l };
    } else {
        l.write("FATAL: boot_services = null\n");
        hang();
    }
    const source = bootSource(fw_state.bs, l) catch |err| {
        l.print("boot: source unavailable: {any}\n", .{err});
        return error.DeviceError;
    };
    const handoff = pipeline.run(l, fw_state.iface(), pol_state.iface(), HHDM_BASE, &source) catch |err| {
        l.print("FATAL: pipeline: {any}\n", .{err});
        hang();
    };
    l.print("handoff: entry={x} ap={x} cr3={x} bi={x}\n", .{ handoff.kernel_entry, handoff.ap_entry, handoff.kernel_cr3, handoff.bootinfo_phys });

    // ExitBootServices: свежая map + key, повтор при invalid-key.
    exitBootServices(&ebs_map) catch |err| {
        l.print("FATAL: ExitBootServices: {any}\n", .{err});
        hang();
    };
    // Post-EBS: ТОЛЬКО serial. ConOut-протокол firmware хранит свои
    // структуры в RAM, которую мы перезаписали образом ядра (paddr
    // 0x200000+) — вызов outputString после EBS = call в никуда
    // (смоук 2026-11-29: #PF по fetch на kernel-VMA из EFI-контекста).
    const sonly: log.Log = serial.sink();
    sonly.write("handoff: boot services закрыты\n");

    // Подъём AP (MMIO/порты после EBS — identity map ещё жив).
    sonly.print("bringUp: tramp={x} cr3={x} target={x} lapic={x} aps={d}\n", .{ handoff.tramp_page, handoff.kernel_cr3, handoff.ap_entry, handoff.lapic_mmio, handoff.apic_ids.len });
    smp.bringUp(
        .{
            .tramp_page_phys = handoff.tramp_page,
            .cr3 = handoff.kernel_cr3,
            .target_vma = handoff.ap_entry,
            .lapic_mmio = handoff.lapic_mmio,
            .hpet_phys = handoff.hpet_phys,
            .apic_ids = handoff.apic_ids,
            .stack_tops_vma = handoff.ap_stacks_vma,
        },
        @as([*]u8, @ptrFromInt(@as(usize, @intCast(handoff.tramp_page))))[0..4096],
        sonly,
    );

    // BSP: прыжок через identity-стаб (cr3/NXE/WP/rdi/rsp -> __kstart).
    smp.writeHandoffStub(
        @as([*]u8, @ptrFromInt(@as(usize, @intCast(handoff.tramp_page))))[0..4096],
        HHDM_BASE + handoff.bootinfo_phys,
        handoff.stack_top_vma,
        handoff.kernel_entry,
    );
    sonly.print("jump: cr3={x} stub={x} bi_vma={x} stack={x}\n", .{ handoff.kernel_cr3, handoff.stub_phys, HHDM_BASE + handoff.bootinfo_phys, handoff.stack_top_vma });
    jump(handoff.kernel_cr3, handoff.stub_phys);

}

fn exitBootServices(buf: []align(8) u8) anyerror!void {
    const st = uefi.system_table;
    const bs = st.boot_services.?;
    var attempt: usize = 0;
    while (attempt < 3) : (attempt += 1) {
        const map = bs.getMemoryMap(buf) catch |err| return err;
        // exitBootServices — Boot Services (не Runtime); 0.17: Error!bool.
        if (bs.exitBootServices(uefi.handle, map.info.key)) |_| {
            return;
        } else |_| {
            continue; // invalid key — свежая map и повтор
        }
    }
    return error.EbsKey;
}

/// Финальный переход: rax = kernel CR3, прыжок на identity-стаб
/// (smp.writeHandoffStub: NXE/WP/cr3/rdi/rsp -> __kstart).
fn hang() noreturn {
    while (true) {
        asm volatile ("hlt");
    }
}

fn jump(kernel_cr3: u64, stub_phys: u64) noreturn {
    asm volatile (
        \\mov %[cr3], %%rax
        \\jmp *%[stub]
        :
        : [cr3] "r" (kernel_cr3),
          [stub] "r" (stub_phys),
        : .{ .memory = true });
    while (true) {
        asm volatile ("hlt");
    }
}
