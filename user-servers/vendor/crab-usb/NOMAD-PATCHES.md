# crab-usb 0.12.1, vendored for nomad

Upstream: crates.io `crab-usb` 0.12.1, copied unchanged except for the
changes below. The workspace uses it through `[patch.crates-io]` in
`user-servers/Cargo.toml`.

## Endpoint transfer rings: 16 pages → 2 pages

`src/backend/kmod/xhci/endpoint.rs`, `ENDPOINT_RING_PAGES`.

Upstream gives every endpoint a 16-page ring (4096 TRBs). For each TRB,
`Finished` keeps an `Arc<FinishedData>` in a `BTreeMap`. That is about
450 KiB of heap and 16 DMA pages per endpoint, or roughly 1.4 MiB of
heap and 48 DMA pages for one USB stick (control, bulk IN, bulk OUT).
`drv-usb` ran out of memory on the second stick.

Two pages give 511 usable TRBs. That is plenty for bulk, interrupt and
control traffic, where a transfer takes at most a few TRBs. A deep
isochronous queue would need more. If such a driver appears, size the
ring by endpoint type in `XhciDevice::create_ep`.

## Root ports: reset a device that connects after init

`src/backend/kmod/xhci/hub.rs`, `handle_reseted`.

Upstream resets every root port once, in `init`, right after the
controller reset. On real hardware a USB 2 device (a keyboard) comes
back only ~100 ms after the controller reset, so it misses that reset:
its port then reads connected but not enabled, and upstream skips it
forever (USB 2 ports enable only through a port reset; USB 3 ports
enable on their own, which is why a USB 3 stick still worked). Seen as
a keyboard whose backlight goes off at boot and never comes back.
Now a connected, not enabled, not resetting port gets a port reset
and goes back to `Uninit`; the next probe finds it enabled.
