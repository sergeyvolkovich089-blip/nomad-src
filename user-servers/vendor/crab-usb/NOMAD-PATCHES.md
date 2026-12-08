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
