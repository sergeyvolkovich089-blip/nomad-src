//! inputabi — INPUT_ABI: the input server's protocol and the code
//! vocabulary (INPUT.md).
//!
//! # The three planes
//!
//! * the **client plane** (`OPEN_SEAT`, `LIST_DEVICES`, `DESCRIBE`,
//!   `QUERY_STATE`, `SET_OUTPUT`, `GRAB`, `UNGRAB`,
//!   `CREATE_VIRTUAL`) — a consumer rides it with a role cap; the
//!   badge names the role ([`INPUT_ROLE_OWNER`] and friends);
//! * the **admin plane** (`SEAT_ASSIGN`, `MINT_OBSERVER`,
//!   `DEVICE_ENABLE`, `SET_SAS`) — the seat administrator's words;
//! * the **driver plane**, split by D2: the server CALLs the claimed
//!   driver's endpoint ([`INPUT_OP_OPEN_SOURCE`], [`INPUT_OP_OUTPUT`]
//!   as a NOTIFY), the driver CALLs back on the conveyed badged ref
//!   ([`INPUT_OP_REGISTER`], [`INPUT_OP_UNREGISTER`],
//!   [`INPUT_OP_EVENT_KICK`]).
//!
//! A driver arrives in one of two shapes (INPUT.md §12, D8): a
//! **task** the Dev catalog opens, or a **library** the host dlopens
//! and drives in-process — [`plugin`] is the second shape's
//! descriptor.
//!
//! # The vocabulary (D1)
//!
//! Every code is a HID **usage**: `page << 16 | id` ([`usage`]). The
//! tables in [`evdev`] translate virtio-input and Wayland (Linux
//! input codes), [`ps2`] translates the i8042's set-2 scancodes; USB
//! HID needs no translation — its usages arrive as they are. The
//! nomad vendor page ([`usage::VENDOR_NOMAD`]) names what HID lacks
//! (the lid, the tablet mode, tool selection).
//!
//! # The event record
//!
//! One 32-byte [`Event`] — the wire shape lives in the generated
//! module (from `include/proto/input.nidl`); the ring plane
//! (`nomad::ring::EventFrame`, D6) carries a byte stream of them,
//! 32-aligned. A device report is a run of records ending with
//! [`INPUT_FLAG_FRAME_END`]; [`INPUT_FLAG_SYNC_LOST`] says events
//! were dropped and the consumer re-syncs through `QUERY_STATE`.

#![no_std]

mod proto;

/// The wire shapes generated from `include/proto/input.nidl`: opcodes,
/// statuses, roles, flags, the typed per-opcode messages and the
/// frame records ([`Event`], [`DeviceDescriptor`], [`DeviceState`],
/// [`DeviceList`], [`SasCombo`], [`Element`]).
pub use proto::*;

/// The HID usage vocabulary: pages, the combinators, the named usages
/// the tables and the consumers speak.
pub mod usage;

/// Linux input codes (evdev): the `EV_*`/`KEY_*`/`BTN_*`/`REL_*`/
/// `ABS_*`/`LED_*` numbers virtio-input produces, and their HID
/// translation, both ways.
pub mod evdev;

/// The PS/2 keyboard's set-2 scancodes and their HID translation
/// (drv-ps2's table — the driver still to come, the vocabulary is
/// here).
pub mod ps2;

/// The loadable source-plugin descriptor (INPUT.md §12, D8): the
/// contract a driver **library** exports so a host — srv-input, or
/// any application with a source of its own — dlopens it and runs
/// the source in-process (the same load discipline drvplugabi's
/// plugin host rides).
pub mod plugin;
