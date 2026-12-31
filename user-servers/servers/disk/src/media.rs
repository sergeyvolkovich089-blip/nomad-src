//! The media lane: how a disk driver hands its disks to SRV.FS.
//!
//! The lane is one session, held for the driver's life: its connection
//! tells SRV.FS which run of the driver a disk belongs to, so a driver
//! that was restarted replaces the disks of the one before it.

use alloc::{format, vec::Vec};

use nomad::cap::{CapHandle, CapKind, Rights, cap_destroy, cap_destroy_owned, cap_mint};
use nomad::server::{Handler, ServerLoop};
use nomad::session::{ClientSession, SessionError, peer_progress};
use nomad::tranche::{ROLE_DOOR_MINT, ROLE_SERVICE, Tranche};
use nomad::wire::MsgRegs;

/// The two caps `<grant service="media"/>` brings, and where to map.
pub struct Lane {
    pub fs_door: CapHandle,
    /// Mints senders of the driver's own doorbell.
    pub door_mint: CapHandle,
    pub pool: CapHandle,
    pub as_cap: CapHandle,
    /// The session's ring, and above it one page for the disk's name.
    pub ring_va: usize,
}

/// One disk as SRV.FS will know it.
pub struct Medium<'a> {
    pub id: u64,
    pub name: &'a str,
    /// What the maker calls the disk, for people; may be empty.
    pub model: &'a str,
    /// `MEDIA_ARRIVE`'s flags: without [`fs::FS_MEDIA_WHOLE`] only the
    /// system's own partition may change.
    pub flags: u64,
    /// The badge SRV.FS's requests for this disk will carry.
    pub badge: u64,
}

const NAME_OFFSET: usize = 0x10000;

impl Lane {
    /// The SRV.FS door and the door mint of a boot tranche.
    pub fn caps(tranche: &Tranche<'_>) -> Option<(CapHandle, CapHandle)> {
        let fs = tranche.all(ROLE_SERVICE).find(|e| e.badge == fs::FS_MEDIA_BRAND)?;
        let mint = tranche.first(ROLE_DOOR_MINT)?;
        Some((CapHandle(fs.handle as usize), CapHandle(mint.handle as usize)))
    }

    pub fn connect(&self) -> Option<ClientSession> {
        ClientSession::connect_conveyed_with_progress(
            self.fs_door, CapKind::Ref, self.pool, self.as_cap, self.ring_va,
            peer_progress(self.fs_door, CapKind::Ref),
        ).ok()
    }

    pub fn disconnect(&self, session: ClientSession) {
        session.disconnect(self.as_cap, CapKind::Ref);
    }

    /// Hands `medium` over: whether SRV.FS mounted something on it at
    /// once. `None`: it did not take the disk. SRV.FS reads the disk
    /// before it answers, so `server` serves `handler` meanwhile.
    pub fn arrive(
        &self,
        session: &mut ClientSession,
        medium: &Medium<'_>,
        server: &mut ServerLoop,
        handler: &mut impl Handler,
    ) -> Option<bool> {
        let frame = CapHandle(nomad::mem::mem_alloc_kind(self.pool, CapKind::Ref, 0).ok()?);
        let result = self.arrive_named(session, medium, frame, server, handler);
        let _ = cap_destroy_owned(frame);
        result
    }

    fn arrive_named(
        &self,
        session: &mut ClientSession,
        medium: &Medium<'_>,
        frame: CapHandle,
        server: &mut ServerLoop,
        handler: &mut impl Handler,
    ) -> Option<bool> {
        let name: Vec<u8> = format!("{}\0{}\0", medium.name, medium.model).into_bytes();
        if name.len() > 4096 {
            return None;
        }
        let name_va = self.ring_va + NAME_OFFSET;
        nomad::mem::mem_map(
            frame, CapKind::Owned, self.as_cap, CapKind::Ref, name_va,
            Rights::READ.union(Rights::WRITE),
        ).ok()?;
        // SAFETY: the page mapped just above is this task's own, and the
        // name fits it.
        unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), name_va as *mut u8, name.len()) };
        nomad::mem::mem_unmap_kind(self.as_cap, CapKind::Ref, name_va, 4096).ok()?;

        let endpoint = CapHandle(cap_mint(
            self.door_mint, CapKind::Ref, Rights::WRITE.union(Rights::TRANSFER), medium.badge as usize,
        ).ok()?);
        let label = cap_mint(
            frame, CapKind::Owned, Rights::READ.union(Rights::MAP).union(Rights::TRANSFER), 0,
        ).ok();
        let Some(label) = label.map(CapHandle) else {
            let _ = cap_destroy(endpoint);
            return None;
        };
        let void = CapHandle(fs::VOID_CAP as usize);
        let caps = [endpoint, label, void, void];
        let words = [fs::FS_OP_MEDIA_ARRIVE, medium.id, medium.id, medium.flags];
        let mut msg = MsgRegs::invocation(0, words, caps.map(|cap| cap.0 as u64));
        let mut peer = peer_progress(self.fs_door, CapKind::Ref);
        let response = session.call_with_progress(&mut msg, &caps, &mut [void; 4], || {
            server.poll_once(handler).map_err(|_| SessionError::Closed)?;
            peer()
        });
        if response.is_err() {
            let _ = cap_destroy(endpoint);
            let _ = cap_destroy(label);
            return None;
        }
        let taken = msg.r[1] == medium.id && msg.r[2] == fs::FS_OK && msg.r[3] == medium.id;
        taken.then_some(msg.r[4] == fs::FS_OK)
    }
}
