//! Настоящий клиент GIO (ring 3, nomad): гибридный транспорт libnomad
//! по образцу link-транспорта — [`nomad::session::ClientSession`]
//! (кольцо разговоров + дверной канал + поезд капов).
//!
//! Компилируется везде, исполняется **только** в ring 3 nomad: на
//! хост-ОС стабы сисколлов означают другое (см. `libnomad/syscall`).
//! Весь диалог [`RealGio`] хост-тестируется через
//! [`crate::fake::FakeChannel`] — та же логика ответов в `GioDevice`,
//! другое «как доходит до мира».
//!
//! ## Один постоянный фрейм
//!
//! При монтировании: `MEM_ALLOC` (order 0 — одна страница 4096; ЗД-2 на
//! перспективу — больший order под мультиблочные транзакции M6), затем
//! `MEM_MAP` окна RW в собственное пространство на
//! [`GIO_FRAME_WINDOW`]. При отключении устройство освобождает окно
//! данных и кольцо IPC.

use crate::channel::{CallResult, ChannelError, GioChannel};
use nomad::MsgRegs;
use nomad::SysResult;
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::session::ClientSession;

/// Окно постоянного фрейма в собственном адресном пространстве: выше
/// арены образов link (0x0000_1000_0000_0000), далеко ниже TLS-окна
/// (0x0000_5000_0000_0000).
pub const GIO_FRAME_WINDOW: u64 = 0x0000_2000_0000_0000;

/// The window's length: one slot per connected device, each slot the
/// frame plus the ring (`RING_PAGES + FRAME_PAGES_MAX` pages). 1 GiB — tens of
/// thousands of devices; the real ceiling is the pool that draws each
/// ring (2026-12-09; it was 1 MiB, ~85 slots).
pub const GIO_FRAME_WINDOW_LEN: usize = 0x4000_0000;

/// Размер страницы ядра (выделение order 0 = одна страница).
const PAGE: u64 = 0x1000;

/// The frame's largest order: 16 pages, 64 KiB — one GIO request moves
/// up to 16 blocks (2026-12-09; was one page, one block per round trip
/// plus a mint and the provider's map/unmap). A fragmented pool gets a
/// smaller frame, down to one page.
const FRAME_ORDER_MAX: usize = 4;
const FRAME_PAGES_MAX: usize = 1 << FRAME_ORDER_MAX;

/// Настоящий GIO-клиент: сессия с дисковым сервером (кольцо + дверной
/// канал + полоса ответов) + окно постоянного фрейма.
pub struct RealGio {
    session: Option<ClientSession>,
    frame_cap: CapHandle,
    frame_va: usize,
    frame_len: usize,
    as_cap: CapHandle,
    as_kind: CapKind,
    peer: (CapHandle, CapKind),
    retained_doorbell: Option<CapHandle>,
}

impl RealGio {
    /// Монтирование: выделить фрейм (`pool`), замапить окно (`as_cap` —
    /// собственный AS-кап из tranche), connect к серверу (`doorbell` —
    /// минтованный отправитель с брендом-идентичностью). Ошибки шва —
    /// [`ChannelError::Frame`].
    pub fn new(
        doorbell: CapHandle,
        doorbell_kind: CapKind,
        pool: CapHandle,
        as_cap: CapHandle,
    ) -> Result<Self, ChannelError> {
        Self::connect(doorbell, doorbell_kind, pool, as_cap, CapKind::Owned, 0)
    }

    pub fn connect_conveyed(
        doorbell: CapHandle,
        pool: CapHandle,
        as_cap: CapHandle,
        slot: usize,
    ) -> Result<Self, ChannelError> {
        Self::connect(doorbell, CapKind::Ref, pool, as_cap, CapKind::Ref, slot)
    }

    fn connect(
        doorbell: CapHandle,
        doorbell_kind: CapKind,
        pool: CapHandle,
        as_cap: CapHandle,
        as_kind: CapKind,
        slot: usize,
    ) -> Result<Self, ChannelError> {
        let stride = (nomad::wire::RING_PAGES + FRAME_PAGES_MAX) * PAGE as usize;
        let frame_va = slot
            .checked_mul(stride)
            .and_then(|offset| (GIO_FRAME_WINDOW as usize).checked_add(offset))
            .filter(|&va| va + stride <= GIO_FRAME_WINDOW as usize + GIO_FRAME_WINDOW_LEN)
            .ok_or(ChannelError::Frame("slot"))?;
        let mut order = FRAME_ORDER_MAX;
        let frame = loop {
            match nomad::mem::mem_alloc_kind(pool, as_kind, order) {
                SysResult::Ok(h) => break CapHandle(h),
                SysResult::Err(_) if order > 0 => order -= 1,
                SysResult::Err(_) => return Err(ChannelError::Frame("MEM_ALLOC")),
            }
        };
        let frame_len = (PAGE as usize) << order;
        if let SysResult::Err(_) = nomad::mem::mem_map(
            frame,
            CapKind::Owned,
            as_cap,
            as_kind,
            frame_va,
            Rights::READ.union(Rights::WRITE),
        ) {
            let _ = nomad::cap::cap_destroy_owned(frame);
            return Err(ChannelError::Frame("MEM_MAP"));
        }
        // The ring sits past the largest frame (the slot's layout does
        // not depend on the order the pool granted).
        let ring_va = frame_va + FRAME_PAGES_MAX * PAGE as usize;
        let session = match as_kind {
            CapKind::Owned => {
                ClientSession::connect(doorbell, doorbell_kind, pool, as_cap, ring_va)
            }
            CapKind::Ref => {
                ClientSession::connect_conveyed_with_progress(
                    doorbell, doorbell_kind, pool, as_cap, ring_va,
                    nomad::session::peer_progress(doorbell, doorbell_kind),
                )
            }
        };
        let session = match session {
            Ok(session) => session,
            Err(_) => {
                let _ = nomad::mem::mem_unmap_kind(as_cap, as_kind, frame_va, frame_len);
                let _ = nomad::cap::cap_destroy_owned(frame);
                return Err(ChannelError::Frame("CONNECT"));
            }
        };
        Ok(Self {
            session: Some(session),
            frame_cap: frame,
            frame_va,
            frame_len,
            as_cap,
            as_kind,
            peer: (doorbell, doorbell_kind),
            retained_doorbell: None,
        })
    }

    /// Take ownership of a conveyed endpoint once the INFO probe succeeds.
    pub fn retain_doorbell(&mut self, doorbell: CapHandle) {
        self.retained_doorbell = Some(doorbell);
    }
}

impl Drop for RealGio {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            session.disconnect(self.as_cap, self.as_kind);
        }
        let _ = nomad::mem::mem_unmap_kind(self.as_cap, self.as_kind, self.frame_va, self.frame_len);
        let _ = nomad::cap::cap_destroy_owned(self.frame_cap);
        if let Some(doorbell) = self.retained_doorbell {
            let _ = nomad::cap::cap_destroy(doorbell);
        }
    }
}

/// How long one request may take. A failed call ends the session for good
/// (the provider may still be writing out of the frame), so the provider
/// must give up first. A request is one command at most (the frame is what
/// drv-usb moves at once): 30 s for each of its three transfers, and time
/// to recover.
const CALL_SECONDS: usize = 120;

impl GioChannel for RealGio {
    fn frame_cap(&self) -> u64 {
        self.frame_cap.0 as u64
    }

    fn frame(&mut self) -> &mut [u8] {
        // SAFETY: окно [frame_va, +frame_len) замаплено RW
        // в `new` и живёт вместе с устройством; `&mut self` исключает
        // наложение читателя и писателя.
        unsafe { core::slice::from_raw_parts_mut(self.frame_va as *mut u8, self.frame_len) }
    }

    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> CallResult {
        let Some(session) = self.session.as_mut() else {
            return Err(ChannelError::Call(0x100));
        };
        // Протокол: фрейм-кап едет поездом (это и есть буфер GIO);
        // данные — четыре слова r2..r5.
        let mut msg = MsgRegs::ZEROED;
        msg.r[1] = data[0];
        msg.r[2] = data[1];
        msg.r[3] = data[2];
        msg.r[4] = data[3];
        let mut train = [CapHandle(nomad::wire::VOID_CAP as usize); 4];
        let frame_ref = if caps[0] == self.frame_cap.0 as u64 {
            let rights = Rights::READ
                .union(Rights::WRITE)
                .union(Rights::MAP)
                .union(Rights::TRANSFER);
            let SysResult::Ok(handle) =
                nomad::cap::cap_mint(self.frame_cap, CapKind::Owned, rights, 0)
            else {
                return Err(ChannelError::Frame("CAP_MINT"));
            };
            train[0] = CapHandle(handle);
            Some(train[0])
        } else {
            None
        };
        let mut reply_caps = [CapHandle(nomad::wire::VOID_CAP as usize); 4];
        let result = session.call_with_progress(
            &mut msg,
            &train,
            &mut reply_caps,
            nomad::session::peer_progress_for(self.peer.0, self.peer.1, CALL_SECONDS),
        );
        if result.is_err() {
            if let Some(frame) = frame_ref {
                let _ = nomad::cap::cap_destroy(frame);
            }
            if let Some(session) = self.session.take() {
                session.release_local(self.as_cap, self.as_kind);
            }
        }
        let r0 = result.map_err(|e| {
            ChannelError::Call(match e {
                nomad::session::SessionError::Kernel(c) => c as u64,
                nomad::session::SessionError::Closed => 0x100,
                nomad::session::SessionError::Ring(_) => 0x101,
                nomad::session::SessionError::Protocol => 0x102,
            })
        })?;
        if r0 != 0 {
            return Err(ChannelError::Call(r0));
        }
        // Ответ сервера — четыре слова данных (r2..r5 → msg.r[1..5]).
        Ok([msg.r[1], msg.r[2], msg.r[3], msg.r[4]])
    }
}
