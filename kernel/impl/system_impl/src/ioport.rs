//! Доступ шириной 1/2/4 байта к диапазону портов из boot-капабилити.

use system_types::capability::{Rights, decode_object_index};
use system_types::task::{CapId, cap_handle_index};
use system_types::kobject::IOPortKObj;
use system_types::traits::arch::Arch;

use crate::abi::CapKind;
use crate::cap::resolve_in_process;
use crate::dispatch::{HandlerOutcome, Syscall, SyscallCtx};
use crate::syserr::SysError;

impl<'a, A: Arch> Syscall<'a, A> {
    /// The offset and length are relative to the source's effective window.
    pub(crate) fn ioport_slice(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
    ) -> Result<usize, SysError> {
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let (object, base, rights) = self.procs.with_process_ref(ctx.proc, |p| {
            let (object, rights) =
                crate::cap::resolve_with_rights::<A, IOPortKObj>(p, args[0], kind, Rights::MINT)?;
            let range = decode_object_index(object);
            let bounds = match kind {
                CapKind::Owned => None,
                CapKind::Ref => p
                    .ref_cap::<IOPortKObj>(CapId::new(cap_handle_index(args[0])))
                    .and_then(|r| r.range_bounds()),
            };
            let (base, len) = bounds.unwrap_or((range & 0xffff, range >> 16));
            let end = args[2].checked_add(args[3]).ok_or(SysError::BadArgument)?;
            if args[3] == 0 || end > len {
                return Err(SysError::BadArgument);
            }
            Ok::<_, SysError>((object, base + args[2], rights))
        })??;
        let handle = self.cap_mint(ctx, &[args[0], args[1], rights.bits() as usize, 0, 0, 0])?;
        let _object = crate::cap::OBJECT_LOCKS.lock(object);
        self.procs.with_process(ctx.proc, |p| {
            p.restrict_range_reference(
                CapId::<IOPortKObj>::new(cap_handle_index(handle)),
                base,
                args[3],
            )
        })??;
        Ok(handle)
    }

    pub(crate) fn ioport_access(
        &self,
        ctx: &SyscallCtx<'a>,
        args: &[usize; 6],
        width: usize,
        value: Option<usize>,
    ) -> Result<HandlerOutcome, SysError> {
        let io = self.port_io.ok_or(SysError::Unavailable)?;
        if !matches!(width, 1 | 2 | 4) {
            return Err(SysError::BadArgument);
        }
        if let Some(v) = value {
            if width < 8 && v >> (width * 8) != 0 {
                return Err(SysError::BadArgument);
            }
        }
        let kind = CapKind::from_arg(args[1]).ok_or(SysError::BadArgument)?;
        let offset = args[2];
        let need = if value.is_some() { Rights::WRITE } else { Rights::READ };
        self.procs.with_process_ref(ctx.proc, |p| {
            let object = resolve_in_process::<A, IOPortKObj>(p, args[0], kind, need)?;
            let range = decode_object_index(object);
            let (base, len) = match kind {
                CapKind::Owned => (range & 0xffff, range >> 16),
                CapKind::Ref => p.ref_cap::<IOPortKObj>(CapId::new(cap_handle_index(args[0])))
                    .and_then(|reference| reference.range_bounds())
                    .unwrap_or((range & 0xffff, range >> 16)),
            };
            // Весь доступ — внутри окна и внутри 16-битного пространства.
            let end = offset.checked_add(width).ok_or(SysError::BadArgument)?;
            if end > len || base + end > 0x1_0000 {
                return Err(SysError::BadArgument);
            }
            let port = (base + offset) as u16;
            let result = match (value, width) {
                (Some(v), 1) => {
                    io.out8(port, v as u8);
                    0
                }
                (Some(v), 2) => {
                    io.out16(port, v as u16);
                    0
                }
                (Some(v), _) => {
                    io.out32(port, v as u32);
                    0
                }
                (None, 1) => usize::from(io.in8(port)),
                (None, 2) => usize::from(io.in16(port)),
                (None, _) => io.in32(port) as usize,
            };
            Ok(HandlerOutcome::Value(result))
        })?
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicU32, Ordering};
    use system_types::capability::{CapabilityData, KernelObjectIndex, encode_object_id};
    use system_types::traits::ioport::PortIo;

    use super::*;
    use crate::abi::{
        CAP_KIND_OWNED, CAP_KIND_REF, SYS_CAP_MINT, SYS_IOPORT_READ, SYS_IOPORT_READ8, SYS_IOPORT_WRITE,
        SYS_IOPORT_WRITE8,
    };
    use crate::dispatch::SyscallFlow;
    use crate::mock::{frame, ok, setup};
    use crate::syserr::{code, decode_error};

    #[derive(Default)]
    struct Ports(AtomicU32);

    impl PortIo for Ports {
        fn in8(&self, port: u16) -> u8 {
            self.0.store(u32::from(port), Ordering::Relaxed);
            0x5a
        }

        fn out8(&self, port: u16, value: u8) {
            self.0.store((u32::from(value) << 16) | u32::from(port), Ordering::Relaxed);
        }

        fn in16(&self, port: u16) -> u16 {
            self.0.store(u32::from(port), Ordering::Relaxed);
            0x5a5b
        }
        fn in32(&self, port: u16) -> u32 {
            self.0.store(u32::from(port), Ordering::Relaxed);
            0x5a5b_5c5d
        }
        fn out16(&self, port: u16, value: u16) {
            self.0.store((u32::from(value) << 16) | u32::from(port), Ordering::Relaxed);
        }
        fn out32(&self, port: u16, value: u32) {
            // Порт в тесте не нужен: значение целиком.
            let _ = port;
            self.0.store(value, Ordering::Relaxed);
        }
    }

    #[test]
    fn sliced_ports_keep_their_bounds_through_mint_and_revoke() {
        let c = setup();
        let object = encode_object_id(IOPortKObj::OBJID, (256 << 16) | 0x600);
        let root = c
            .env
            .procs
            .with_process(c.pid, |p| {
                p.insert_owned::<IOPortKObj>(CapabilityData::new(object))
                    .unwrap()
                    .handle()
            })
            .unwrap();
        let slice = ok(
            &c,
            crate::abi::SYS_IOPORT_SLICE,
            [root, CAP_KIND_OWNED, 0x20, 8, 0, 0],
        );
        let child = ok(
            &c,
            crate::abi::SYS_IOPORT_SLICE,
            [slice, CAP_KIND_REF, 2, 2, 0, 0],
        );
        let copy = ok(
            &c,
            SYS_CAP_MINT,
            [child, CAP_KIND_REF, Rights::READ.bits() as usize, 0, 0, 0],
        );
        let io = Ports::default();
        let sc = c.env.syscall().with_port_io(&io);
        let ctx = c.env.ctx(c.task, c.pid);
        let call = |number, args| {
            let mut f = frame(number, args);
            sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock());
            f.result
        };
        assert_eq!(
            call(SYS_IOPORT_READ8, [copy, CAP_KIND_REF, 1, 0, 0, 0]),
            0x5a
        );
        assert_eq!(io.0.load(Ordering::Relaxed), 0x623);
        assert_eq!(
            decode_error(call(SYS_IOPORT_READ8, [copy, CAP_KIND_REF, 2, 0, 0, 0])),
            Some(code::BAD_ARGUMENT)
        );
        assert_eq!(
            decode_error(call(
                crate::abi::SYS_IOPORT_SLICE,
                [child, CAP_KIND_REF, 0, 3, 0, 0]
            )),
            Some(code::BAD_ARGUMENT)
        );
        ok(&c, crate::abi::SYS_CAP_REVOKE, [root, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode_error(call(SYS_IOPORT_READ8, [copy, CAP_KIND_REF, 0, 0, 0, 0])),
            Some(code::CAP_NOT_FOUND)
        );
    }

    #[test]
    fn ioport_calls_enforce_range_rights_and_byte_width() {
        let c = setup();
        let object_id = encode_object_id(IOPortKObj::OBJID, (8 << 16) | 0xfff8);
        let owned = c.env.procs.with_process(c.pid, |p| {
            p.insert_owned::<IOPortKObj>(CapabilityData::new(object_id)).unwrap().handle()
        }).unwrap();
        let read_ref = ok(
            &c,
            SYS_CAP_MINT,
            [owned, CAP_KIND_OWNED, Rights::READ.bits() as usize, 0, 0, 0],
        );
        let io = Ports::default();
        let sc = c.env.syscall().with_port_io(&io);
        let ctx = c.env.ctx(c.task, c.pid);
        let call = |number, args| {
            let mut f = frame(number, args);
            assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Returned);
            f.result
        };

        assert_eq!(call(SYS_IOPORT_READ8, [read_ref, CAP_KIND_REF, 7, 0, 0, 0]), 0x5a);
        assert_eq!(io.0.load(Ordering::Relaxed), 0xffff);
        assert_eq!(call(SYS_IOPORT_WRITE8, [owned, CAP_KIND_OWNED, 2, 0x81, 0, 0]), 0);
        assert_eq!(io.0.load(Ordering::Relaxed), 0x81_fffa);

        let denied_write = call(SYS_IOPORT_WRITE8, [read_ref, CAP_KIND_REF, 0, 0x10, 0, 0]);
        assert_eq!(decode_error(denied_write), Some(code::CAP_RIGHTS_MISMATCH));
        for offset in [8, usize::MAX] {
            let past_end = call(SYS_IOPORT_READ8, [owned, CAP_KIND_OWNED, offset, 0, 0, 0]);
            assert_eq!(decode_error(past_end), Some(code::BAD_ARGUMENT));
        }
        let wide_value = call(SYS_IOPORT_WRITE8, [owned, CAP_KIND_OWNED, 0, 0x100, 0, 0]);
        assert_eq!(decode_error(wide_value), Some(code::BAD_ARGUMENT));
        assert_eq!(io.0.load(Ordering::Relaxed), 0x81_fffa);
    }

    #[test]
    fn wide_ioport_calls_check_the_whole_access_against_the_window() {
        let c = setup();
        // Окно 0x600..0x608 (PM1a-подобное: 16-битный регистр на +4).
        let object_id = encode_object_id(IOPortKObj::OBJID, (8 << 16) | 0x600);
        let owned = c.env.procs.with_process(c.pid, |p| {
            p.insert_owned::<IOPortKObj>(CapabilityData::new(object_id)).unwrap().handle()
        }).unwrap();
        let io = Ports::default();
        let sc = c.env.syscall().with_port_io(&io);
        let ctx = c.env.ctx(c.task, c.pid);
        let call = |number, args| {
            let mut f = frame(number, args);
            assert_eq!(sc.dispatch(&ctx, &mut f, &mut c.env.queue.lock()), SyscallFlow::Returned);
            f.result
        };
        let o = CAP_KIND_OWNED;

        assert_eq!(call(SYS_IOPORT_READ, [owned, o, 4, 2, 0, 0]), 0x5a5b);
        assert_eq!(io.0.load(Ordering::Relaxed), 0x604);
        assert_eq!(call(SYS_IOPORT_READ, [owned, o, 4, 4, 0, 0]), 0x5a5b_5c5d);
        assert_eq!(call(SYS_IOPORT_READ, [owned, o, 7, 1, 0, 0]), 0x5a);
        assert_eq!(call(SYS_IOPORT_WRITE, [owned, o, 4, 0x3c00, 2, 0]), 0);
        assert_eq!(io.0.load(Ordering::Relaxed), 0x3c00_0604);
        assert_eq!(call(SYS_IOPORT_WRITE, [owned, o, 0, 0xdead_beef, 4, 0]), 0);
        assert_eq!(io.0.load(Ordering::Relaxed), 0xdead_beef);

        // Хвост доступа за окном: 2 байта с +7, 4 байта с +5.
        for (off, width) in [(7, 2), (5, 4), (8, 1)] {
            let r = call(SYS_IOPORT_READ, [owned, o, off, width, 0, 0]);
            assert_eq!(decode_error(r), Some(code::BAD_ARGUMENT), "off={off} width={width}");
        }
        // Ширина вне 1/2/4 и значение шире ширины.
        for width in [0, 3, 8] {
            let r = call(SYS_IOPORT_READ, [owned, o, 0, width, 0, 0]);
            assert_eq!(decode_error(r), Some(code::BAD_ARGUMENT), "width={width}");
        }
        let r = call(SYS_IOPORT_WRITE, [owned, o, 0, 0x1_0000, 2, 0]);
        assert_eq!(decode_error(r), Some(code::BAD_ARGUMENT));
        assert_eq!(io.0.load(Ordering::Relaxed), 0xdead_beef);
    }
}
