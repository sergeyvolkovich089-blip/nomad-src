# PORTING GUIDE — Mimoza userspace → nomad kernel

This is the internal contract for porting the Mimoza userspace to the
nomad kernel. Read it fully before touching a crate.

## The two worlds

| old Mimoza kernel | nomad kernel (new) |
|---|---|
| `SYS_CALL`/`SYS_RETURN`/`SYS_SEND`/`SYS_WAIT`, 10 message registers, stolen invocations | `IPC_*` channels: one `u64` word + one cap per message; blocking send/recv |
| endpoint caps + brands | channel caps; the **badge of the sender cap is the brand** |
| frame caps conveyed in message slots | cap-in-message (`IPC_SEND` with `cap_h`, MOVE/COPY) — the "cap train" |
| pool caps, `SYS_POOL_ALLOC` | `MEM_ALLOC(pool, order)` → `FrameRangeKObj` |
| `SYS_MAP`/`SYS_UNMAP` keyed by phys | `MEM_MAP(frame, as, va, rights)` / `MEM_UNMAP(as, va, len)` keyed by VA |
| `SYS_CAP_ENUM` birthright discovery | the **boot tranche**: one page the loader bakes, VA in `arg0`, self-AS handle in `arg1` |
| keeper / fault delivery | `TASK_FAULT_BIND`/`TASK_FAULT_INFO`/`TASK_RESUME` + `TASK_EXIT_BIND` |
| `SYS_LOG` | **kernel gap** → `nomad::log::log` (in-process ring; PORT.md lists the gap) |
| `SYS_TASK_CREATE` + `SYS_TASK_START(ip, sp, arg)` | `AS_CREATE` + `MEM_ALLOC/MEM_MAP` + `TASK_CREATE` + `TASK_CTX_CREATE` + `TASK_CTX_REGS` + `TASK_START` |
| IRQ: `SYS_IRQ_CREATE`/`SYS_IRQ_BIND` to endpoint, stolen wake | seed IRQ caps (boot) + `IRQ_BIND(irq, sleep_handle, badge)`; the demux worker converts wakes to doorbell words |
| MSI-X vectors | **kernel gap** (net driver only) — honest stubs |
| LQ / futex | **kernel gap** — the `futex` abi crate keeps its seam, no real backend |

## libnomad (the crate every server links)

`libnomad/` — lib name `nomad`. Two layers:

1. **Vendored mirror** (verbatim from kernel `userspace/libuserspace`, Russian
   docs stay — mirror discipline): `abi`, `syscall`, `cap`, `mem`, `sleep`,
   `time`, `task`, `task_group`, `ipc`, `urpc`, `dma`, `boot`, `resproto`.
   Key items: `CapHandle`, `Rights`, `CapKind`, `ipc_send`, `ipc_recv`,
   `ipc_send_cap`, `ipc_recv_buf`, `mem_alloc`, `mem_map`, `cap_mint`,
   `cap_mint_into`, `task_*`, `irq_bind`, `irq_ack`, `time_now`.

2. **Port layer** (new, English docs):
   - `wire` — `MsgRegs` (the unchanged ten-register file), doorbell word
     packing, the conversation `RingHeader`/slots, `SlotFrame` codec,
     `RingPublish`/`RingConsume`.
   - `session` — `ClientSession` (connect/call/send), `SessionTable` +
     `ServerSession` (badge-keyed, the old brand-keyed sessions).
   - `window` — `WindowManager` (scratch/pinned mappings, free list, pool
     draws) over the `WindowSys` seam; `RealWindowSys` for the target.
   - `tranche` — the boot tranche (parse/encode, `ROLE_*` constants).
   - `loader` — the process loader (`LoaderSys` seam, `SpawnPlan`).
   - `log` — the honest in-process log ring (kernel gap).

## The porting pattern (per crate)

**The house rule survives: every server's logic stays untouched; only the
Real adapters and the composition roots change.** Concretely:

1. **Imports**: `mimoza::` → `nomad::` (already swept mechanically).
   `nomad::MsgRegs` is the same type the codecs expect.
2. **Transport seams**: the `KernelSeam`-style traits stay, their `Real*`
   impls are rewritten on libnomad primitives:
   - `map_frame(cap, ...)` → `WindowManager::map_scratch(CapHandle(cap), pages, rights)`
   - `unmap(phys)` → `WindowManager::unmap(va)` (the seam's MapView carries `va`)
   - `pool_alloc()` → `WindowManager::draw_frame(pages)`
   - `mint_read_window(...)` → `cap_mint(frame, Ref, READ|MAP, badge)`
   - `send_completion`/async SEND → `ClientSession::send` or raw
     `ipc_send_cap` on the target's doorbell
   - `endpoint_grant(parent_proc, ep, brand)` → `cap_mint_into(child_as, chan, WRITE|TRANSFER, brand)`
3. **Entry loops** (`serve.rs`/`shim.rs` run loops): the old
   `wait → invocation → return` becomes:
   ```text
   loop {
       let (word, badge) = ipc_recv(doorbell)     // one park point, as before
       match kind(word) {
           CONNECT      => map the conveyed ring frame, table.put(badge, …)
           REQ / NOTIFY => frame = ring.consume(slot); train caps from the
                           following TRAIN words; dispatch; write the reply
                           into the same slot; DONE (+ reply train) on the
                           session's reply sender
           IRQ          => the old notification branch (line badge in aux)
       }
   }
   ```
   See the reference port: `servers/disk/src/shim.rs` (server side) and
   `fs/gio-device/src/real.rs` (client side).
4. **Composition roots** (`main.rs` with the `boot` feature): birthright
   discovery by cap_enum → parse the boot tranche from `arg0`:
   ```rust
   let tranche = nomad::tranche::Tranche::parse(arg0_page);
   let as_cap  = tranche.first(ROLE_SELF_AS);
   let pool    = tranche.first(ROLE_POOL);
   let doorbell= tranche.first(ROLE_DOORBELL);
   ```
5. **IRQ**: instead of endpoint-stolen IRQ wakes, spawn the demux worker
   (the loader supports it; see `libnomad/src/loader.rs` docs) that
   `SLEEP_WAIT`s and forwards `IRQ` doorbell words. In v1 servers that
   poll (serial), a polling `NOTIFY` self-send also satisfies the seam.
6. **Honest stubs**: where nomad has no counterpart (MSI-X, LQ, log),
   write the stub with the kernel-gap comment (`// KERNEL GAP (PORT.md …`)
   and a named error — never a silent success.

## Testing rules

- `cargo test -p <crate>` must be green on the host. The Fake twins are
  the acceptance tests — if your port breaks a host test, the port is
  wrong, not the test.
- No new host-visible behavior: the dispatchers' tests pin the wire; the
  port must not change any `abi/*` codec.
- The `boot` binaries only build for `x86_64-unknown-none`
  (`required-features`); host builds never compile them. Keep it that way.

## Layout constants (libnomad `loader::layout`)

`IMAGE_BASE 0x1_0000_0000`, `STACK_TOP 0x2_0000_1000`,
`TRANCHE_VA 0x2_0000_2000`, `WINDOW_BASE 0x3_0000_0000`,
`WINDOW_CEILING 0x3_1000_0000`. Servers place their window managers at
`WINDOW_BASE..`.
