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

## Hubs and enumeration (2026-12-14)

Found on a real board: a stick on port 4 of a hub behind a hub, with a
full speed audio adapter on port 3, never appeared. QEMU hides most of
this: its only hub is USB 1.1, and it checks neither hub slots nor
address 0.

* **One device at address 0** (`kmod/hub/device.rs`, `changed_ports`).
  Upstream reset every port of a hub and only then addressed the
  devices. Now a call hands out one new device, and `Core` calls again
  after it has its address. A device that failed has its port disabled.
* **A failure stays local** (`kmod/kcore.rs`, `probe_devices`). Any error
  ended the whole walk, lost the devices already found, and left the port
  marked as done. Now the port is tried again in later passes, up to
  `MAX_PORT_ATTEMPTS` times per physical connect. A hub that does not
  answer three passes in a row is enumerated anew.
* **Hub slot fields go through Configure Endpoint** (`xhci/device.rs`,
  `update_hub_inner`) on xHCI newer than 0.95: Evaluate Context ignores
  them (4.6.7). Without them the controller does not know the hub's TT.
* **SuperSpeed hubs**: their own port status layout (every device read as
  low speed), their change bits, warm reset of a dead link. 10 Gbit/s
  devices behind a hub are addressed as 5 Gbit/s.
* **Quick replug**: a connection change between two polls is a new device,
  on root ports too; root port change bits are now cleared, without which
  the controller reports a port only once.
* **Waits**: reset recovery 50 ms, SET_ADDRESS recovery 10 ms, the hub's
  own power-good time, port reset up to 800 ms.
* The think time of a TT was one step short; a too deep chain is an error,
  not an assertion; the hub descriptor is no longer read past its buffer.

## Control transfers recover (2026-12-14)

`ty/ep/mod.rs`, `EndpointHandle::control`. A STALL of any optional
request (a string, SET_IDLE) left the control endpoint halted and the
device unusable. The endpoint is now reset after a failure. With
`KernelOp::now` a transfer is given up after 5 s; `abort` does the same
for any request. Transaction, babble and split errors count as a halt
too, not only STALL.

## Slots and the command ring (2026-12-14)

* `xhci/host.rs`, `new_device`: a failed device gives its slot back.
* `xhci/device.rs`, `endpoint_address_dci`: the control endpoint is DCI 1.
  As 0, its completion route outlived the device, and the next device in
  the same slot failed with "Queue full".
* `kmod/queue.rs`: `TWaiter` releases its slot. The command ring panicked
  at its first wrap, after 511 commands.
* `xhci/device.rs`: the default pipe's packet size on SuperSpeed is an
  exponent; Context Entries is the last DCI, not one more; bulk endpoints
  have an average TRB length.

## Tests

`cargo test --lib` in this directory. The tests take their locks from
`drivers/usb/src/locks.rs`. The bus model is at the end of `kcore.rs`.
