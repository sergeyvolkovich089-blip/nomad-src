//! PM_ABI — the loader's protocol (docs/servers.md §14): the words
//! **SRV.Exec** — the application loader the iter-14 split raised out
//! of the old monolith — speaks to a session owner (the process round's
//! door the clients always knew). SRV.Perm remains the **authorization
//! server**: the signature gate, the key custody, and this protocol's
//! one word the loader itself consults — `PM_OP_AUTHORIZE` (the verdict
//! over a conveyed frame; the split's own story lives in the `permgate`
//! crate, the record both sides share).
//!
//! ## The ceiling, by construction
//!
//! An application never receives a capability the launching session
//! did not itself hold and choose to convey: every grant the manager
//! mints is a derivation of a cap that rode the `LAUNCH` call, and —
//! since invocation-conveyed capabilities are derivation roots — a
//! revoke from the session owner withdraws what the application
//! holds, however it traveled. The **manifest only narrows**: a
//! service the manifest does not declare never reaches the app, and a
//! declared service whose conveyance slot is void refuses the whole
//! launch (the honest `PM_E_NO_SERVICE` — a session cannot grant what
//! it does not hold). The rights word SRV.Auth projects
//! (`AUTH_OP_RIGHTS`) is the *session owner's* ceiling word — the
//! dictionary bits below are the same bits; the manager enforces the
//! conveyed-caps ceiling, the policy word advises the conveiance.
//!
//! ## The process words (v2 — the pid discipline)
//!
//! The **pid**: the index of the launched app's own service channel in
//! the manager's cap table (a `CapHandle`'s low 48 bits). One number,
//! three homes: the LAUNCH reply's `word0`, the app's own doorbell
//! badge (the child's `getpid()` answers the number its parent's
//! `fork()` saw), and the `TASK_EXIT_BIND` badge — the death word
//! arrives **pre-badged with the pid**, so the wait needs no registry
//! of its own. The pid table IS the capability table: unique while
//! the cap lives, dense, reaped when the row is.
//!
//! The **birth blob** (the argv/envp conveyor): the wire's four data
//! words cannot carry a string, so the blob rides ahead of the launch
//! in 16-byte `PM_OP_ARGV` appends into a per-brand pending buffer
//! (the launches are strictly sequential on the one loop — one
//! pending slot is the whole truth), and the next `LAUNCH` of that
//! brand consumes it: the manager bakes the bytes into a page frame,
//! maps it into the child at the loader's `ARGV_VA`, and leaves a
//! `ROLE_ARGV` tranche entry pointing at it. The blob is OPAQUE to
//! the manager (argv\0envp\0fd-map — the fork marker row rides
//! inside envp; the child's birth parses and strips it, libposix's
//! `environ` module's own word). A failed launch consumes it too
//! (the retry re-sends — the honest word).
//!
//! The **exec relay** (`PM_OP_RESPAWN`): an `execve` cannot swap an
//! image in place, so the caller arms a respawn of ITS OWN pid (the
//! badge IS the pid — the app's authority over its own row, minted by
//! the manager itself), then issues a normal `LAUNCH` with the new
//! image; the manager relaunches under the same pid, rekeys the
//! registry row onto the new ctx, and re-binds the OLD ctx's death
//! word to the [`PM_DEATH_SUPPRESS`] badge — the relay's own exit is
//! the row's continuation, never a death. `PM_OP_WAIT` is the death
//! relay home: a zombie row answers its exit word and retires.
//!
//! ## Message layout (the invocation convention: 4 data + 4 cap slots)
//!
//! ```text
//! LAUNCH:  data = [op, tag, image_handle, sidecar_handle]
//!          caps  = [fs_ep, purse, service_a?, service_b?]
//!          reply data = [tag, status, pid, granted_mask]
//!          reply caps = [proc_cap (a derivation), -, -, -]
//! KILL:    data = [op, tag, pid, 0]           reply = killed
//! STATUS:  data = [op, tag, pid, 0]           reply = alive + mask
//! ARGV:    data = [op, tag, word0, word1]    (16 blob bytes)
//!          reply = err/ok — the blob's budget word rides word0 on
//!          refusal (`PM_E_ARGS`)
//! RESPAWN: data = [op, tag, pid, 0]           (arm the displace)
//!          reply = ok — the NEXT launch of the brand respawns pid
//! WAIT:    data = [op, tag, pid, flags]        flags bit0 = NOHANG,
//!          bit1 = PARK (v3 — the caller conveys a wake handle in
//!          caps[0]; the reply’s word1 = PM_WAIT_PARKED once the
//!          wait is registered — the client parks on its own handle,
//!          the death’s wake is the server’s word)
//!          reply data = [tag, status, reaped, death_word]
//! SIGNAL:  data = [op, tag, pid, sig]           (v3 — the cross-
//!          process delivery: the door word PM_SIGNAL_MARK|sig rides
//!          the app’s own service channel; SIGKILL routes the destroy
//!          lever)
//!          reply = killed / the refusal
//! AUTHORIZE (v4 — the loader’s consult, exec→perm):
//!          data = [op, tag, 0, 0]
//!          caps  = [gate frame (a conveyed READ|TRANSFER reference
//!          to a page whose head carries permgate’s 128-byte record:
//!          image digest ‖ manifest digest ‖ signature), -, -, -]
//!          reply data = [tag, status, verdict, 0] — the verdict word
//!          is PM_AUTH_VERIFIED / PM_AUTH_UNSIGNED / PM_AUTH_REFUSED;
//!          a refused frame (wrong object, refused map) answers
//!          PM_E_BAD_FRAME — a refusal, never a pass (fail-closed is
//!          the gate’s own law)
//! ```
//!
//! The `image_handle`/`sidecar_handle` name files **in the caller's
//! FS session**: the FS-endpoint cap riding caps[0] carries the
//! session's brand, so the manager reads the image and its sidecar
//! with the session's authority and never sees a path. The purse
//! (caps[1]) is the application's whole wallet — the load's frames,
//! and the app's own spending money after it, all draw there.
//!
//! The **service slots**: caps[2]/caps[3] carry (in dictionary order)
//! the service caps the session conveys for the manifest's declared
//! services beyond `fs` — `net` first, then `timer`. `fs` itself
//! rides caps[0] (the very cap the reads used): a declared `fs` grant
//! is a derivation of it, so the application appears to SRV.FS as the
//! session itself (the per-brand table is the session's — the UPM
//! inheritance shape).
//!
//! ## The sidecar (one page)
//!
//! `<image>.mf` — the manifest text (the grammar below) followed by
//! the 64-byte raw Ed25519 signature tail. The signed message is
//! `SHA-256(image bytes) || SHA-256(manifest text)`: the signature
//! covers the program **and its permission declaration** (a swapped
//! manifest cannot widen the grants — it breaks the signature). The
//! public key is the compiled-in dev key, overridable by the
//! `perm.key.w0..w3` facts; `perm.signcheck` = `off` (the documented
//! dev mode) disables the check.
//!
//! ## The app birthright (entry slots, consecutive)
//!
//! | slot | grant |
//! |---|---|
//! | `arg + 0` | the app's own proc cap |
//! | `arg + 1` | its service endpoint (brand [`APP_SERVICE_BRAND`]) |
//! | `arg + 2` | its pool — a `DELEGATE` derivation of the conveyed purse |
//! | `arg + 3..` | the granted services, dictionary order (`fs`, `net`, `timer`) |
//!
//! The launcher's `proc_cap` reply is a derivation the manager keeps
//! the source of (a revoke reclaims it).
//!
//! ## The manifest grammar (fail-closed)
//!
//! ```xml
//! <?xml version="1.0"?>
//! <app name="hello">
//!   <grant service="fs"/>
//!   <grant service="net"/>
//! </app>
//! ```
//!
//! One root `app` (a `name` attribute, `[a-z0-9._-]{1,31}`), up to 8
//! `grant` children (a `service` attribute from the closed
//! dictionary), nothing else — no text, no unknown elements, no
//! unknown attributes, no duplicates. The grammar's alphabet is so
//! small the parser *is* the whitelist (the dev-plane XML subset's
//! fail-closed discipline, tightened to this fixed shape; the
//! signature's digest covers the bytes).

#![no_std]

//! The protocol version this crate speaks (v9: a program launches
//! programs — a `LAUNCH` from an app with void `fs` and purse slots
//! takes the app's own session and pool (the caps ride packed: a
//! console launch's sender is then `caps[0]`), its services are capped by
//! the app's, and `PM_OP_NARROW` withholds more; v8: the cross-box signal —
//! `PM_OP_SIGNAL`'s conveyed proc reference; v7: the process view —
//! `PM_OP_LIST`/`PM_OP_INFO`; v6: the **watch plane** —
//! `PM_OP_WATCH_TICKET`/`WATCH`/`UNWATCH`, a class server's
//! subscription to a client's death and exec on top of the keeper's
//! own delivery, DRIVER-MODEL.md §4.1; v5: the manager's own pid
//! counter — [`PM_PID_FIRST`]; v4: the loader split’s
//! round — `PM_OP_AUTHORIZE`, the exec→perm gate consult over the
//! conveyed frame, and the verdict words `PM_AUTH_*`; v3 answered the
//! park-and-signal round — `PM_OP_WAIT`’s `PARK` bit with the conveyed
//! wake handle, and `PM_OP_SIGNAL`’s doorbell delivery; v2 answered
//! the pid discipline, v1 the kernel task id).
/// v10 (2026-12-16, ROADMAP B.4 process model C): process groups and
/// sessions, control events for every program, the launch attributes.
/// v11: pipes the manager owns. v12 (2026-12-17): `FILE_PASS`.
/// v13: `SOCK_PASS` — net sockets handed to the child. v14: shared
/// memory objects (`MEMFD_*`). v15: cancel pending launch context.
/// v16: pipe grants have a distinct tranche role (24, not library pins).
/// v17: `LAUNCH_DESKTOP`; the `wayland` grant is the door of the desktop
/// the app runs in. v18 (2026-12-26): the launch attributes `SCOPE_READ`
/// and `SCOPE_FULL`, a child that sees only the directories named.
/// v20 (2026-12-29): `FORK` conveys a terminal for the child.
pub const PM_VERSION: u64 = 20;

/// The void capability id (matches `libmimoza`'s `abi::VOID_CAP`).
pub const VOID_CAP: u64 = u64::MAX;

// ---------------------------------------------------------------------------
// Request opcodes (stable — never renumber)
// ---------------------------------------------------------------------------

/// `LAUNCH`: read the sidecar, verify the signature, load the image
/// suspended through the linker pipeline, grant the manifest ∩
/// conveyance rights, lift the task.
pub const PM_OP_LAUNCH: u64 = 1;
/// `KILL`: destroy an app this brand launched (the registry is
/// per-brand — another session's task id is `PM_E_NO_TASK`).
pub const PM_OP_KILL: u64 = 2;
/// `STATUS`: an app's liveness and granted-services mask (the
/// launching brand's own apps only).
pub const PM_OP_STATUS: u64 = 3;
/// `ARGV`: append 16 bytes (`word0`, `word1` little-endian) to the
/// calling brand's pending **birth blob** — the argv/envp/fd-map
/// conveyor the next `LAUNCH` of the brand bakes into the child (the
/// process round's W2). Each caller's blob is its own; past the budget
/// it refuses `PM_E_ARGS`.
pub const PM_OP_ARGV: u64 = 4;
/// `RESPAWN`: arm the exec relay — the NEXT `LAUNCH` of this brand
/// relaunches its image **under the same pid** (the registry row
/// rekeys onto the new ctx; the old ctx's death word is re-badged to
/// [`PM_DEATH_SUPPRESS`] — the row's continuation, never a death).
/// The authority is the badge: an app's PM-session badge IS its own
/// pid (the manager's own mint), so only the app itself — or the
/// session that launched it — can arm its respawn.
pub const PM_OP_RESPAWN: u64 = 5;
/// `WAIT`: the death relay — a zombie row answers its death word and
/// retires (`waitpid`'s server half, W4). `flags` bit0 = `NOHANG`
/// (the poll word: a living child answers `reaped = 0`; the CALLER
/// parks — the server's one loop never may).
/// v10: the reply's `word0` is the reaped pid when the wait named any
/// child (`pid = 0`), the plain 1 when it named one.
pub const PM_OP_WAIT: u64 = 6;
/// `SIGNAL` (v3): the cross-process signal word — the delivery is a
/// doorbell word (`PM_SIGNAL_MARK|sig`) the manager SENDs onto the
/// target app's own service channel (its front door, the channel the
/// pid names); the app's libposix drains the door at its poll points
/// and the signal lands in the broker. `SIGKILL` routes the destroy
/// lever (the kill word's own shape); `sig == 0` is the existence
/// probe. The registry is brand-scoped as ever: a session signals
/// the apps it launched (the pid alone is not authority).
/// v8 (2026-12-12): `caps[0]` may convey a **reference to the target's
/// process capability** — the cross-box authority: `CAP_SAME` against
/// the manager's own lever names the row regardless of brand (the pid
/// argument is then only the refusal's detail). The reference is spent
/// by the attempt, match or no match; a repeat signal conveys a fresh
/// one. A void slot keeps the brand-scoped pid path.
pub const PM_OP_SIGNAL: u64 = 7;
/// `AUTHORIZE` (v4 — the loader split's own word): the exec→perm
/// consult — the loader conveys the gate frame (permgate's 128-byte
/// record: the image digest of the very bytes it would map, the
/// manifest digest, the signature tail) and the authorization server
/// answers the verdict word. The consult rides SRV.Perm's own door
/// (the [`PM_GATE_BRAND`] grant in exec's birthright); the loader's
/// clients never speak this word — PM_ABI's process words stay their
/// lane, unchanged since v3.
pub const PM_OP_AUTHORIZE: u64 = 8;
/// `WATCH_TICKET` (v6): the CALLING app asks for a **watch ticket** on
/// itself — its consent to be watched by whoever it hands the ticket
/// to. The authority is the badge (an app's PM badge IS its pid; a
/// caller that is no live app refuses `PM_E_NO_TASK`). The reply's
/// cap slot carries the ticket: a reference to the manager's private
/// anchor object, rights `TRANSFER` only (it can move, never copy,
/// wait or signal), badged with the ticket id. `word0` = the pid.
pub const PM_OP_WATCH_TICKET: u64 = 9;
/// `WATCH` (v6): a class server redeems a ticket its client conveyed.
/// `caps[0]` = the ticket (moved), `caps[1]` = the **sink** — a
/// reference to the server's own doorbell channel, rights
/// `WRITE|TRANSFER`, badged by the server with [`PM_WATCH_SINK_BADGE`]
/// set (the server's session key in the low bits). `arg` = flags
/// ([`PM_WATCH_FLAG_QUIESCE`] is reserved, refused in v6). The manager
/// checks the ticket is a reference to ITS anchor (`CAP_SAME` — a
/// forged channel with the same badge fails), consumes it, and stores
/// the sink. Reply: `word0` = the **attested pid** of the ticket's
/// issuer, `word1` = the watch id. Events then land on the sink as
/// raw death-shaped words ([`PM_WATCH_EXEC`], or the death word).
pub const PM_OP_WATCH: u64 = 10;
/// `UNWATCH` (v6): `arg` = the watch id; only the brand that created
/// the watch may drop it. The sink reference is released.
pub const PM_OP_UNWATCH: u64 = 11;
/// LAUNCH with a foreground terminal sender in caps[2], in place of net.
pub const PM_OP_LAUNCH_TERMINAL: u64 = 12;
/// LAUNCH with a pad sender (include/proto/pad.nidl) in caps[2], in place of
/// net: the child's tranche gets it as `ROLE_PAD`.
pub const PM_OP_LAUNCH_PAD: u64 = 13;
/// `LIST` (v7, 2026-12-10): walks every app the manager keeps — the
/// read-only process view (`ps`): every client may list, none may
/// steer a foreign app by it (KILL/SIGNAL stay brand-scoped). `arg` =
/// the cursor (0 first). Reply: `word0` = the pid (0 — the walk is
/// over), `word1` = the next cursor (low 32 bits) | [`PM_LIST_ALIVE`]
/// | [`PM_LIST_MINE`].
pub const PM_OP_LIST: u64 = 14;
/// `INFO` (v7): one listed app's detail. `arg` = the pid, `arg2` = the
/// field: [`PM_INFO_CPU`] — `word0` = run time in `TIME_FREQ` ticks,
/// `word1` = the granted mask; [`PM_INFO_NAME`] — `word0`/`word1` =
/// the name's 16 bytes (argv[0]'s last path element, NUL-padded).
pub const PM_OP_INFO: u64 = 15;
/// `NARROW` (v9): `arg` = the service rights (`RIGHT_*`) the NEXT
/// `LAUNCH` of this brand withholds from the child, `arg2` = flags,
/// none defined yet (non-zero refuses `PM_E_ARGS`). The child starts
/// without them even when its manifest declares them. A launch
/// consumes the word, success or refusal. Narrowing only: no word
/// widens what the launch would grant.
pub const PM_OP_NARROW: u64 = 16;

/// `LAUNCH_ATTR` (v10): a word for the NEXT `LAUNCH`/`RESPAWN` of this
/// brand, like `NARROW`: `arg` = the attribute ([`PM_ATTR_SIGNALS`],
/// [`PM_ATTR_PGROUP`], [`PM_ATTR_SETSID`], [`PM_ATTR_SCOPE_READ`],
/// [`PM_ATTR_SCOPE_FULL`]), `arg2` = its value. A launch
/// consumes them, success or refusal.
pub const PM_OP_LAUNCH_ATTR: u64 = 17;
/// `RUNTIME` (v10): the CALLING app's runtime reads control events from
/// its door from now on. `arg` = the dialect ([`PM_RUNTIME_POSIX`]).
/// Until a program says so — a native one never does — the manager
/// carries out each event's default action itself ([`pm_default`]).
/// An exec'd image starts without it.
pub const PM_OP_RUNTIME: u64 = 18;
/// `SETPGID` (v10): `arg` = the pid (0 — the caller), `arg2` = the group
/// (0 — that pid). POSIX's rules: the caller or its own child, in the
/// caller's session, not a session leader, a child that has not
/// exec'd ([`PM_E_EXECD`]), into its own group or one that exists in
/// that session.
pub const PM_OP_SETPGID: u64 = 19;
/// `SETSID` (v10): the caller starts a session and a group, both its
/// pid; a group leader refuses [`PM_E_NO_AUTHORITY`]. `word0` = the sid.
pub const PM_OP_SETSID: u64 = 20;
/// `GETPGID` (v10): `arg` = the pid (0 — the caller), `arg2` = 0 for
/// the group, 1 for the session. `word0` = the answer. Only processes of
/// the caller's realm ([`pm_same_realm`]).
pub const PM_OP_GETPGID: u64 = 21;
/// `STOPPED` (v10, job control): the CALLING app's runtime has stopped
/// it on event `arg` (a stop signal). The manager records the stop for
/// its launcher's `WAIT` with [`PM_WAIT_FLAG_STOPPED`] and puts
/// [`PM_EV_CHILD`] on the launcher's door. The continue is the
/// manager's own: a [`PM_EV_CONTINUE`] sent to a stopped app records it
/// (for [`PM_WAIT_FLAG_CONTINUED`]) and tells the launcher the same way.
pub const PM_OP_STOPPED: u64 = 22;

/// `PIPE_CREATE` (v11, ROADMAP B.3): the manager makes a pipe for the
/// CALLING app and owns it — the page frame and the DATA and ROOM
/// channels (`include/proto/pipe.nidl`) — for as long as any process holds an
/// end; the caller holds both. References land in the caller's space:
/// `word0` = the pipe id, `word1` = the frame (READ|WRITE|MAP). At most
/// [`PM_PIPES_PER_APP`] pipes held per app.
pub const PM_OP_PIPE_CREATE: u64 = 23;
/// `PIPE_CAPS` (v11): `arg` = a pipe the caller holds. `word0` = DATA,
/// `word1` = ROOM (READ|WRITE references in the caller's space).
pub const PM_OP_PIPE_CAPS: u64 = 24;
/// `PIPE_CLOSE` (v11): `arg` = the pipe, `arg2` = the ends
/// ([`PM_PIPE_READ`], [`PM_PIPE_WRITE`]) the caller no longer holds.
/// The manager updates the page's counts and rings both channels; the
/// last holder's close frees the pipe.
pub const PM_OP_PIPE_CLOSE: u64 = 25;
/// `PIPE_PASS` (v11): `arg` = the pipe, `arg2` = ends the caller holds;
/// its next launch hands them to the child — the frame and both
/// channels as tranche entries of role `PIPE_ROLE_FD_CAP`
/// (`include/proto/pipe.nidl`), `aux` = `id << 8 | k` (k: 0 frame, 1 DATA,
/// 2 ROOM), `badge` = the ends — and the child holds them from its
/// start. A refused launch passes nothing.
pub const PM_OP_PIPE_PASS: u64 = 26;
/// Snapshot the calling app. The arguments are child bootstrap IP and saved
/// frame VA. The pending 16-byte blob carries the caller's TLS base and
/// a flag word (bit 0 includes the startup linker's library/TLS ranges).
/// `caps[0]` (v20) is the sender of the terminal the child shares, or void.
pub const PM_OP_FORK: u64 = 27;
/// Return the caller's living parent, or 1 after reparenting.
pub const PM_OP_GETPPID: u64 = 28;
/// Poll the forked child's bootstrap. A successful reply's word0 is 1
/// once libposix has restored its process-local resources.
pub const PM_OP_FORK_STATUS: u64 = 29;
/// `FILE_PASS` (v12): `arg` = an open handle of the caller's FS
/// session; its next launch (or respawn) hands the child a copy under
/// the same number in the child's own session (srv-fs `GIVE`), before
/// the child runs. A handle the caller does not hold refuses the
/// launch; a refused launch passes nothing.
pub const PM_OP_FILE_PASS: u64 = 30;
/// Files one launch hands on at most ([`PM_OP_FILE_PASS`]).
pub const PM_FILE_PASSES_MAX: usize = 64;
/// `SOCK_PASS` (v13): `arg` = a socket handle the caller holds at
/// SRV.Net; its next launch hands the child the same socket under the
/// same handle (SRV.Net `GIVE`, before the child runs), a respawn keeps
/// it (every socket not passed closes for the new image). A socket the
/// caller does not hold refuses the launch. A manager without SRV.Net
/// refuses [`PM_E_NO_SERVICE`] at the pass. `fork` needs no pass: the
/// child holds every socket the parent does.
pub const PM_OP_SOCK_PASS: u64 = 32;
/// Sockets one launch hands on at most ([`PM_OP_SOCK_PASS`]).
pub const PM_SOCK_PASSES_MAX: usize = 64;

// -- v14: shared memory objects (memfd) --------------------------------
//
// The manager owns each object's frames (allocated from the pool of the
// app that grows it, so the memory is billed to it) and the list of
// processes holding it. A process holds an object by references it
// counts itself: one per open description, and one while it has any
// mapping of it. The object is freed when no process holds a reference
// (freeing earlier would unmap it under a holder). The manager maps
// the frames into the caller's space itself; the app never holds them.

/// `MEMFD_CREATE` (v14): a new empty object; the caller holds one
/// reference. Answers the id.
pub const PM_OP_MEMFD_CREATE: u64 = 33;
/// `MEMFD_RESIZE`: `arg` the id, `arg2` the size in bytes. Growing adds
/// frames from the caller's pool (contents stay, new bytes are zero);
/// shrinking keeps the frames (the pages past the end are not mapped
/// again). Answers nothing.
pub const PM_OP_MEMFD_RESIZE: u64 = 34;
/// `MEMFD_SIZE`: `arg` the id. Answers the size in bytes.
pub const PM_OP_MEMFD_SIZE: u64 = 35;
/// `MEMFD_MAP`: maps pages of the object into the caller's space;
/// the words are [`memfd_map_words`]. Pages past the object's size are
/// left unmapped. With [`PM_MEMFD_MAP_REF`] the caller takes one more
/// reference (its first mapping of the object).
pub const PM_OP_MEMFD_MAP: u64 = 36;
/// `MEMFD_CLOSE`: `arg` the id; the caller drops one reference.
pub const PM_OP_MEMFD_CLOSE: u64 = 37;
/// `MEMFD_PASS`: `arg` the id; the caller's next launch hands the child
/// the object (one reference), a respawn keeps it (every object not
/// passed is let go). `fork` needs no pass: the child holds what the
/// parent holds, with the same references.
pub const PM_OP_MEMFD_PASS: u64 = 38;
/// Discard only this brand's pending launch context, if any. No child
/// is started; another brand's pending launch is never affected.
pub const PM_OP_ARGV_RESET: u64 = 39;
/// `LAUNCH_DESKTOP` (v17): `LAUNCH` of a user's desktop, from a boot
/// program alone (the login screen). `caps` = the user's FS session, the
/// purse, SRV.Display's master door, the seat owner's door at SRV.Input;
/// the last two reach the child as services under their brands (the low
/// 32 bits of their badges). The child also gets a door of its own, a
/// `ROLE_DOORBELL` entry badged [`PM_WAYLAND_BRAND`]: the `wayland`
/// grant of every program that descends from it is a sender of that door.
/// It takes half of the purse, for itself and for all it starts.
pub const PM_OP_LAUNCH_DESKTOP: u64 = 40;
/// `EXIT` (v19): the calling app ends with the code `arg` (its low
/// byte), all its threads with it. For a thread that is not the main
/// one: the kernel's `TASK_EXIT` ends that thread alone, and the
/// manager hears only of the main one. Its caller is gone before the
/// reply.
pub const PM_OP_EXIT: u64 = 41;
/// Objects the manager keeps at most.
pub const PM_MEMFDS_MAX: usize = 1024;
/// Objects one app holds at most.
pub const PM_MEMFDS_PER_APP: usize = 64;
/// Objects one launch hands on at most.
pub const PM_MEMFD_PASSES_MAX: usize = 16;
/// The largest object, in pages (256 MiB).
pub const PM_MEMFD_MAX_PAGES: u64 = 1 << 16;
/// Frames (each an owned capability of the manager's) one object, one
/// app and the manager hold at most: the manager's capability table
/// must never be an app's to fill.
pub const PM_MEMFD_FRAMES_PER_OBJECT: usize = 1024;
pub const PM_MEMFD_FRAMES_PER_APP: usize = 2048;
pub const PM_MEMFD_FRAMES_MAX: usize = 8192;
/// `MEMFD_MAP`'s prot bits.
pub const PM_MEMFD_MAP_READ: u64 = 1;
pub const PM_MEMFD_MAP_WRITE: u64 = 2;
/// `MEMFD_MAP`: the caller takes a reference.
pub const PM_MEMFD_MAP_REF: u64 = 4;

/// `MEMFD_MAP`'s two words: `arg` = id (24 bits) | flags (3 bits) << 24
/// | first page << 27; `arg2` = page-aligned VA | page count << 47 >> 12
/// (the count rides the VA's free bits: 47-bit VA, 29-bit count).
pub const fn memfd_map_words(id: u64, flags: u64, first: u64, va: u64, pages: u64) -> (u64, u64) {
    (id & 0xFF_FFFF | (flags & 7) << 24 | first << 27, (va >> 12) | pages << 35)
}

/// [`memfd_map_words`] read back: `(id, flags, first, va, pages)`.
pub const fn memfd_map_unpack(arg: u64, arg2: u64) -> (u64, u64, u64, u64, u64) {
    (arg & 0xFF_FFFF, arg >> 24 & 7, arg >> 27, (arg2 & ((1 << 35) - 1)) << 12, arg2 >> 35)
}

/// A pipe's read end ([`PM_OP_PIPE_CLOSE`], [`PM_OP_PIPE_PASS`]).
pub const PM_PIPE_READ: u64 = 1;
/// A pipe's write end.
pub const PM_PIPE_WRITE: u64 = 2;
/// Pipes one app may hold at once.
pub const PM_PIPES_PER_APP: usize = 32;
/// Pipes the manager keeps at once.
pub const PM_PIPES_MAX: usize = 1024;

/// `LAUNCH_ATTR` attributes. `SIGNALS`: the child's ignored signals in
/// the low 32 bits, its blocked ones in the high 32 (sigset words: bit
/// `n-1` is signal `n`) — what the manager honours until the child's
/// runtime takes over: an ignored event drops, a blocked one waits on
/// the door.
pub const PM_ATTR_SIGNALS: u64 = 1;
/// The child's group: 0 — its own pid, else a group of the caller's
/// session.
pub const PM_ATTR_PGROUP: u64 = 2;
/// The child starts its own session (and group).
pub const PM_ATTR_SETSID: u64 = 3;
/// The value is a directory's handle in the FS session the launch takes
/// (`caps[0]`, or the caller's own): the child, and all it starts, see
/// that directory to read only, and nothing but the directories so named
/// (srv-fs `SCOPE_READ`, before the child runs). Up to [`PM_SCOPES_MAX`]
/// words add up. A handle srv-fs refuses refuses the launch.
pub const PM_ATTR_SCOPE_READ: u64 = 4;
/// The same with all the rights the caller has there.
pub const PM_ATTR_SCOPE_FULL: u64 = 5;
/// Directories one launch scopes its child to at most.
pub const PM_SCOPES_MAX: usize = 16;

/// `RUNTIME` dialects: what the runtime calls the events. The words on
/// the door are the same for all (see [`PM_EV_INTERRUPT`]); a dialect
/// names who translates them.
pub const PM_RUNTIME_POSIX: u64 = 1;

/// `SIGNAL`'s group bit (v10, in `arg2` beside the number): `arg` is a
/// group — 0 the caller's own, [`PM_GROUP_ALL`] every process of the
/// caller's realm but itself (`kill(-1)`). `word0` = how many got it;
/// members outside the realm are skipped, none reached at all is
/// [`PM_E_NO_AUTHORITY`], no member is [`PM_E_NO_TASK`].
pub const PM_SIGNAL_GROUP: u64 = 1 << 8;

/// On the door (v10), beside a terminal stop (`SIGTSTP`/`SIGTTIN`/
/// `SIGTTOU`): the target's group is orphaned, so at its default the
/// event is dropped, not a stop (POSIX).
pub const PM_SIGNAL_ORPHANED: u64 = 1 << 8;
pub const PM_GROUP_ALL: u64 = u64::MAX;

/// `WAIT`'s group bit (v10): `arg` is a group (0 — the caller's own):
/// a zombie child of the caller in it — `word0` is then its pid (not the
/// plain 1 a pid wait answers), `word1` the death word — or 0 while
/// children of the group live, or [`PM_E_NO_TASK`] when it has none.
pub const PM_WAIT_FLAG_GROUP: u64 = 4;
/// `WAIT`'s keep bit (v10, `WNOWAIT`): the zombie answers and stays
/// waitable.
pub const PM_WAIT_FLAG_KEEP: u64 = 8;
/// `WAIT`'s stopped bit (v10, `WUNTRACED`): a child stopped since it was
/// last reported answers [`PM_STATE_STOPPED`]`|sig`, and stays.
pub const PM_WAIT_FLAG_STOPPED: u64 = 16;
/// `WAIT`'s continued bit (v10, `WCONTINUED`): a child continued since
/// it was last reported answers [`PM_STATE_CONTINUED`], and stays.
pub const PM_WAIT_FLAG_CONTINUED: u64 = 32;
/// `WAIT`'s no-exited bit (v10, `waitid` without `WEXITED`): ended
/// children are not answered.
pub const PM_WAIT_FLAG_NO_EXITED: u64 = 64;
/// The `WAIT` words for a child that has not ended (v10): bits 59 and 58,
/// below the death kinds of bits 60..63.
pub const PM_STATE_STOPPED: u64 = 1 << 59;
pub const PM_STATE_CONTINUED: u64 = 1 << 58;

/// The child event on a launcher's door (v10): `PM_SIGNAL_MARK |
/// PM_EV_CHILD` and, above the number, what happened — bits 8..16 the
/// POSIX `si_code` (`CLD_*`), 16..24 the status (exit code or signal),
/// 24..56 the child's pid. A runtime that reads only the low 7 bits
/// sees a plain SIGCHLD.
pub const fn pm_child_word(code: u64, status: u64, pid: u64) -> u64 {
    PM_SIGNAL_MARK | PM_EV_CHILD | (code & 0xff) << 8 | (status & 0xff) << 16 | (pid & 0xffff_ffff) << 24
}
/// POSIX's `CLD_*` codes the child word carries.
pub const PM_CLD_EXITED: u64 = 1;
pub const PM_CLD_KILLED: u64 = 2;
pub const PM_CLD_DUMPED: u64 = 3;
pub const PM_CLD_STOPPED: u64 = 5;
pub const PM_CLD_CONTINUED: u64 = 6;

/// Control events (v10): one vocabulary for every box. The values are
/// the POSIX signal numbers — the door word stays `PM_SIGNAL_MARK|n`,
/// libposix reads it as the signal, another runtime maps the names (a
/// Windows console runtime: `INTERRUPT` is `CTRL_C_EVENT`, `QUIT` is
/// `CTRL_BREAK_EVENT`, `HANGUP` is `CTRL_CLOSE_EVENT`).
pub const PM_EV_HANGUP: u64 = 1;
pub const PM_EV_INTERRUPT: u64 = 2;
pub const PM_EV_QUIT: u64 = 3;
pub const PM_EV_KILL: u64 = 9;
pub const PM_EV_TERMINATE: u64 = 15;
pub const PM_EV_CHILD: u64 = 17;
pub const PM_EV_CONTINUE: u64 = 18;
pub const PM_EV_STOP: u64 = 19;
pub const PM_EV_TERMINAL_STOP: u64 = 20;

/// What the manager does for a program whose runtime does not read
/// events (v10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmDefault {
    /// The program ends as killed by the event (POSIX's terminate and
    /// core-dump defaults).
    Terminate,
    /// Nothing: ignored by default (child, urgent, window size), or a
    /// stop/continue a program without a runtime cannot do.
    Nothing,
}

/// The default action of event `n` (1..=31) for a program without a
/// runtime.
pub const fn pm_default(n: u64) -> PmDefault {
    match n {
        17 | 18 | 19 | 20 | 21 | 22 | 23 | 28 => PmDefault::Nothing,
        1..=31 => PmDefault::Terminate,
        _ => PmDefault::Nothing,
    }
}

/// The realm the group calls reach (v10): the same Nomad user session
/// (`auth_session`), and for programs outside any user session (0) the
/// same POSIX session too — system programs do not form one realm.
pub const fn pm_same_realm(auth_a: u64, sid_a: u64, auth_b: u64, sid_b: u64) -> bool {
    auth_a == auth_b && (auth_a != 0 || sid_a == sid_b)
}

/// `LIST`'s `word1`: the app lives (else a zombie awaiting WAIT).
pub const PM_LIST_ALIVE: u64 = 1 << 32;
/// `LIST`'s `word1`: the caller's own brand launched the app (it may
/// kill or signal it).
pub const PM_LIST_MINE: u64 = 1 << 33;
/// `INFO` fields.
pub const PM_INFO_CPU: u64 = 0;
pub const PM_INFO_NAME: u64 = 1;

/// Whether the opcode starts a program.
pub const fn launch_opcode(opcode: u64) -> bool {
    opcode == PM_OP_LAUNCH || opcode == PM_OP_LAUNCH_DESKTOP || console_launch(opcode)
}

/// Whether a launch opcode conveys a console sender in caps[2].
pub const fn console_launch(opcode: u64) -> bool {
    opcode == PM_OP_LAUNCH_TERMINAL || opcode == PM_OP_LAUNCH_PAD
}

// ---------------------------------------------------------------------------
// Reply status codes (stable — never renumber)
// ---------------------------------------------------------------------------

/// Success.
pub const PM_OK: u64 = 0;
/// The opcode is not one this server speaks.
pub const PM_E_BAD_OPCODE: u64 = 1;
/// The request lacks the authority it needs: no/void FS cap or purse
/// (detail 0), or the user's account does not hold a service the
/// manifest declares (detail = the missing RIGHT_* bits).
pub const PM_E_NO_AUTHORITY: u64 = 2;
/// A file read refused (no such handle, a closed session, a short or
/// oversized sidecar — the detail word names which).
pub const PM_E_BAD_HANDLE: u64 = 3;
/// The sidecar's manifest did not parse (the grammar is closed).
pub const PM_E_BAD_MANIFEST: u64 = 4;
/// The signature check refused (no key match — or no signature at
/// all, in the checking mode).
pub const PM_E_SIGNATURE: u64 = 5;
/// The manifest declared a service whose conveyance slot was void —
/// the session cannot grant what it does not hold.
pub const PM_E_NO_SERVICE: u64 = 6;
/// A load or kernel effect refused mid-launch (the half-built task
/// was destroyed; the raw word rides the reply).
pub const PM_E_RESOURCES: u64 = 7;
/// The per-brand registry is full.
pub const PM_E_TABLE_FULL: u64 = 8;
/// `KILL`/`STATUS` named a task this brand did not launch.
pub const PM_E_NO_TASK: u64 = 9;
/// Reserved flag bits in a `LAUNCH`.
pub const PM_E_BAD_FLAGS: u64 = 10;
/// The birth blob's refusal: an append past [`PM_ARGV_MAX`], or a blob a
/// launch was asked to bake with none pending (the detail word is the
/// budget).
pub const PM_E_ARGS: u64 = 11;
/// 14 (v10) — `SETPGID` on a child that has exec'd (POSIX's `EACCES`).
pub const PM_E_EXECD: u64 = 14;
/// The requested operation or caller configuration cannot be forked.
pub const PM_E_FORK_UNSUPPORTED: u64 = 15;
/// The source still has multiple live threads.
pub const PM_E_FORK_BUSY: u64 = 16;
/// The AUTHORIZE consult's frame refusal (v4): a void frame cap, a
/// wrong object type, or a refused read-only map (the detail word
/// rides the kernel's code). Fail-closed is the gate's own law — an
/// unreadable frame is never an unsigned pass.
pub const PM_E_BAD_FRAME: u64 = 12;
/// The watch plane's refusal (v6): the conveyed ticket is void, is not
/// a reference to the manager's anchor (`CAP_SAME` said no), or names
/// a ticket already redeemed or retired; or the sink is void.
pub const PM_E_BAD_TICKET: u64 = 13;

// ---------------------------------------------------------------------------
// Brands
// ---------------------------------------------------------------------------

/// The brand the **loader's** service endpoint carries (the discovery
/// word; consumers' connect grants mint their own views). The door is
/// SRV.Exec's since the iter-14 split — the word never moved: every
/// client that ever asked for "psrv" asks the same brand, the body
/// behind it did.
pub const PM_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"psrv") as u64;

/// The brand the **authorization server's** own service endpoint
/// carries (SRV.Perm's door since the split — the AUTHORIZE consult's
/// destination; the loader's birthright carries the connect grant
/// under this word, and nothing else ever needed it).
pub const PM_GATE_BRAND: u64 = u32::from_le_bytes(*b"pgsv") as u64;

/// The brand of every launched application's own service endpoint
/// (the app's front door; the manager keeps the mint source).
pub const APP_SERVICE_BRAND: u64 = u32::from_le_bytes(*b"apsv") as u64;

/// The brand of the manager's death-watch notifications (an app that
/// exits deliberately — the ud2-exit convention — never faults to its
/// keeper; the kernel blocks it and fires the watch).
pub const PM_BRAND_DEATH: u64 = u32::from_le_bytes(*b"pmex") as u64;

// ---------------------------------------------------------------------------
// The process words' constants (the v2 round)
// ---------------------------------------------------------------------------

/// The birth blob's budget: argv, the environment and the fd-map
/// together. cargo hands rustc some KiB of both.
pub const PM_ARGV_MAX: usize = 64 * 1024;

/// The first pid the manager hands out (v5). Pids are the manager's
/// own counter — the **identity lives in the manager, not in a
/// capability slot** (v2–v4 used the service channel's slot index:
/// per-type cap tables start every kind at index 0, so the first
/// launch answered pid 0 — `fork()`'s child word and `waitpid`'s
/// any-child word at once). Below this line are the boot set's pids:
/// SRV.Sys.Init badges each boot task's doorbell with its supervision
/// id (small, nonzero), so `getpid` never answers 0 anywhere.
pub const PM_PID_FIRST: u64 = 0x1000;
/// The last pid (C's `pid_t` is a signed 32-bit word); the counter
/// wraps back to [`PM_PID_FIRST`], skipping the pids still live in the
/// registry (zombies included — a pid is reusable only once reaped).
pub const PM_PID_MAX: u64 = 0x7FFF_FFFF;

/// `PM_OP_WAIT`'s poll bit (the caller parks, never the server).
pub const PM_WAIT_FLAG_NOHANG: u64 = 1;

/// `PM_OP_WAIT`'s **park bit** (v3): the CALLER conveys a wake handle
/// (a minted sync-object reference) in `caps[0]`; the manager
/// registers the wait and answers `word1 = PM_WAIT_PARKED` — the
/// client parks on its own handle (`SLEEP_WAIT`, the real kernel
/// park), the manager's death watch wakes it with the dead pid as
/// the badge, and the re-poll reaps the zombie. A refused park (no
/// handle conveyed, or the table full) answers the plain "lives"
/// word — the v2 caller's poll cadence is the fallback discipline,
/// stated.
pub const PM_WAIT_FLAG_PARK: u64 = 2;

/// The `WAIT`-with-PARK reply's marker (v3): `word1` answers this
/// word once the wait is REGISTERED — a v2 server's "lives" reply
/// carries `word1 = 0` (the death-word slot's zero), so the client
/// knows the difference and parks only on the real word (a v2
/// server never strands a v3 caller on an unwakeable park).
pub const PM_WAIT_PARKED: u64 = 1;

/// The cross-process **signal door word's** marker (v3): the high
/// bit of the word the manager SENDs onto the app's own service
/// channel — no doorbell kind (bits 56..58) and no death word (bits
/// 60..62) ever sets it, so the app's drain tells the signal word
/// from every other word the channel can carry. The signal number
/// rides the low 7 bits.
pub const PM_SIGNAL_MARK: u64 = 1 << 63;

/// The signal word's number half (the low 7 bits — the POSIX row's
/// own budget, 1..=31).
pub const fn pm_signal_number(word: u64) -> u64 {
    word & 0x7F
}

/// Shapes the delivery word (`PM_SIGNAL_MARK | sig`).
pub const fn pm_signal_word(sig: u64) -> u64 {
    PM_SIGNAL_MARK | (sig & 0x7F)
}

/// The relay-suppression badge bit: a respawn re-binds the OLD ctx's
/// death word to `pid | PM_DEATH_SUPPRESS` — the exec relay's own
/// `_exit` arrives under it and the reap branch ignores it (the
/// row's continuation, never a death; the badge's own high bit,
/// mirroring the kernel's own timeout-badge discipline).
pub const PM_DEATH_SUPPRESS: u64 = 1 << 63;

/// The AUTHORIZE reply's verdict words (v4 — the loader split's
/// vocabulary; permgate's `Admit` on the wire):
/// 1 — the signature verified against the configured key.
pub const PM_AUTH_VERIFIED: u64 = 1;
/// 2 — the gate is off (`perm.signcheck = off`): the launch proceeds
/// unverified, the reply says so (the documented dev mode's own word).
pub const PM_AUTH_UNSIGNED: u64 = 2;
/// 3 — the signature refused (wrong key, tampered bytes, no tail) —
/// or the consult failed closed (a dead gate is a refusal, never a
/// silent pass; the gate's own law).
pub const PM_AUTH_REFUSED: u64 = 3;

/// The watch event marker (v6): an **exec** of the watched pid — the
/// image was replaced under the same pid, every session of the old
/// image is dead. The event word is `TASK_DEATH_EXIT | PM_WATCH_EXEC`,
/// so it routes through the server loop's death branch (bits 60..62)
/// like any death word; the payload bit tells it apart (real exit
/// statuses are 32-bit). Any other event word IS the death word.
pub const PM_WATCH_EXEC: u64 = 1 << 59;

/// The exit word of a process a signal ended (ROADMAP B.4, process
/// model A): libposix exits with `PM_EXIT_SIGNALED | sig` when a
/// signal's default action ends it, so the parent's `waitpid` answers
/// `WIFSIGNALED` with `WTERMSIG == sig`, not an exit code. An exit code
/// is 8 bits, so the bit never meets one.
pub const PM_EXIT_SIGNALED: u64 = 1 << 30;

/// The kernel's death kinds (mirrors of `TASK_DEATH_*`, the top three
/// bits of every death word — permabi stays free of the syscall crate).
pub const PM_DEATH_EXIT: u64 = 1 << 60;
pub const PM_DEATH_KILL: u64 = 1 << 61;
pub const PM_DEATH_FAULT: u64 = 1 << 62;

/// The sink badge namespace (v6 convention): a class server badges
/// every sink it hands the manager with this bit, and the root line
/// never mints a client door with it. A death-shaped word arriving on
/// the server's doorbell under a badge WITHOUT the bit came through
/// some client's door — a forgery, dropped. Badges of derived
/// references cannot be changed (`derive` keeps the source badge), so
/// a client cannot re-badge its door into the namespace.
pub const PM_WATCH_SINK_BADGE: u64 = 1 << 62;

/// `WATCH` flag (reserved for tier H, DRIVER-MODEL.md §4.1): stop the
/// keeper's verdict on a fault until the subscriber quiesced the
/// device. v6 refuses it with `PM_E_BAD_FLAGS`.
pub const PM_WATCH_FLAG_QUIESCE: u64 = 1;

/// Is this sink event an exec (else it is the death word itself)?
pub const fn pm_watch_is_exec(word: u64) -> bool {
    word & PM_WATCH_EXEC != 0 && word & PM_DEATH_EXIT != 0
}

/// The exec event's word.
pub const fn pm_watch_exec_word() -> u64 {
    PM_DEATH_EXIT | PM_WATCH_EXEC
}

/// The death word's exit-code band (`TASK_DEATH_EXIT | code` — the
/// code rides the low 60 bits; the kind the top three).
pub const PM_DEATH_MASK: u64 = (1 << 60) - 1;

// ---------------------------------------------------------------------------
// The service dictionary (the manifest's grant words)
// ---------------------------------------------------------------------------

/// The `fs` service: the session's own FS endpoint (caps[0] of the
/// `LAUNCH`) — a declared grant is a derivation of it, so the app
/// shares the session's per-brand FS table.
pub const SERVICE_FS: &str = "fs";
/// The `net` service: SRV.Net's endpoint, conveyed in caps[2].
pub const SERVICE_NET: &str = "net";
/// The `timer` service: SRV.Timer's endpoint, conveyed in caps[3].
pub const SERVICE_TIMER: &str = "timer";
/// The `auth` service (2026-12-10): SRV.Auth's user plane (the user
/// list, account management under per-call credentials). Not conveyed
/// by the launcher: the manager holds SRV.Auth's door from Init
/// ([`PM_AUTH_BRAND`]) and mints each app its own brand of it
/// ([`auth_app_brand`]).
pub const SERVICE_AUTH: &str = "auth";
/// The brand of the SRV.Auth door Init grants the manager.
pub const PM_AUTH_BRAND: u64 = u32::from_le_bytes(*b"aupm") as u64;

/// An app's own brand at SRV.Auth: the pid under the `au` tag.
pub const fn auth_app_brand(pid: u64) -> u64 {
    (u16::from_le_bytes(*b"au") as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// Whether `badge` is a program's own at SRV.Auth's door (the manager
/// mints them; a system server's grant carries another word).
pub const fn is_auth_app_brand(badge: u64) -> bool {
    badge >> 48 == u16::from_le_bytes(*b"au") as u64
}

/// The `media` service (2026-12-11): the file server's media words that
/// disk utilities need (volume listing, check, format). Like `auth` it is
/// not conveyed by the launcher: the manager holds an FS door from Init
/// ([`PM_MEDIA_BRAND`]) and mints each app its own badge of it
/// ([`media_app_brand`]); the file server reads the `fm` tag and lets
/// only the listing, check and format words through.
pub const SERVICE_MEDIA: &str = "media";
/// The brand of the FS door Init grants the manager for `media`.
pub const PM_MEDIA_BRAND: u64 = u32::from_le_bytes(*b"mdpm") as u64;

/// An app's own badge at the file server's media plane: the pid under
/// the `fm` tag (the tag is `fs::FS_MEDIA_USER_TAG`).
pub const fn media_app_brand(pid: u64) -> u64 {
    (u16::from_le_bytes(*b"fm") as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// The `devices` service (2026-12-12): SRV.Dev's catalog, read-only
/// (`ENUM`, `DESCRIBE`, `EVENTS`, `TREE` — the `devtree` utility). Like
/// `media`, the manager holds the door from Init ([`PM_DEVICES_BRAND`])
/// and mints each app its own badge ([`devices_app_brand`]); SRV.Dev
/// reads the `dv` tag (`devabi::DEV_VIEWER_TAG`) and refuses every
/// acting word.
pub const SERVICE_DEVICES: &str = "devices";
/// The `wayland` service: the public door of the desktop the app was
/// started in ([`PM_OP_LAUNCH_DESKTOP`]) — for Wayland clients and the
/// desktop's own protocol (the CONNECT word says which, include/proto/stream.nidl).
/// Outside a desktop there is no such service. The manager mints each app
/// its own badge ([`wayland_app_brand`]): the desktop knows the process
/// behind a connection.
pub const SERVICE_WAYLAND: &str = "wayland";
/// The badge under which a desktop finds its own door.
pub const PM_WAYLAND_BRAND: u64 = u32::from_le_bytes(*b"wayl") as u64;
/// The tag of an app's own badge at the compositor's door.
pub const WAYLAND_APP_TAG: u16 = u16::from_le_bytes(*b"wl");

/// An app's own badge at the compositor: the pid under the `wl` tag.
pub const fn wayland_app_brand(pid: u64) -> u64 {
    (WAYLAND_APP_TAG as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}
/// The brand of the SRV.Dev door Init grants the manager for `devices`.
pub const PM_DEVICES_BRAND: u64 = u32::from_le_bytes(*b"dvpm") as u64;

/// An app's own badge at SRV.Dev: the pid under the `dv` tag.
pub const fn devices_app_brand(pid: u64) -> u64 {
    (u16::from_le_bytes(*b"dv") as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// The brand of the net door Init grants the manager for `net`: the
/// source of the grant where the launcher conveys none (a console launch
/// spends that cap slot on the terminal's sender).
pub const PM_NET_BRAND: u64 = u32::from_le_bytes(*b"ntpm") as u64;
/// The tag of an app's own badge at the net door.
pub const NET_APP_TAG: u16 = u16::from_le_bytes(*b"nt");

/// An app's own badge at the net door (the manager's door only): the pid
/// under the `nt` tag. SRV.Net keys sockets by badge, so apps never see
/// each other's.
pub const fn net_app_brand(pid: u64) -> u64 {
    (NET_APP_TAG as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// The `pkg` service (2026-12-28): SRV.Pkg, the packages in `/apps`. The
/// manager holds the door from Init ([`PM_PKG_BRAND`]) and mints each app its
/// own badge ([`pkg_app_brand`]), whose tag says whether the program runs for
/// an administrator of the accounts. A system without SRV.Pkg just leaves the
/// service out: a shell has it for the sake of what it starts.
pub const SERVICE_PKG: &str = "pkg";
/// The brand of the SRV.Pkg door Init grants the manager for `pkg`.
pub const PM_PKG_BRAND: u64 = u32::from_le_bytes(*b"pkpm") as u64;

/// An app's own badge at SRV.Pkg: the pid under the `pk` tag, `pa` for one
/// that may change what is installed (pkgabi's `APP_TAG`, `ADMIN_TAG`).
pub const fn pkg_app_brand(pid: u64, admin: bool) -> u64 {
    let tag = if admin { *b"pa" } else { *b"pk" };
    (u16::from_le_bytes(tag) as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// The `install` service (2026-12-28): the file server's installer plane, a
/// place for another system on a disk. The manager holds the door from Init
/// ([`PM_INSTALL_BRAND`]) only on a system whose boot plan says so
/// (`doors=install`: an installer's image) and mints each app its own badge
/// ([`install_app_brand`]). Elsewhere the service is left out, as `pkg` is:
/// a desktop lists it for the sake of what it starts.
pub const SERVICE_INSTALL: &str = "install";
/// The brand of the FS door Init grants the manager for `install`.
pub const PM_INSTALL_BRAND: u64 = u32::from_le_bytes(*b"inpm") as u64;

/// An app's own badge at the installer plane: the pid under the `fi` tag
/// (`fs::FS_INSTALL_USER_TAG`).
pub const fn install_app_brand(pid: u64) -> u64 {
    (u16::from_le_bytes(*b"fi") as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// The `netconf` service (2026-12-29): changing the network interface's
/// configuration at SRV.Net. It rides the manager's `net` door under a badge
/// of its own ([`net_config_brand`]), and only an administrator's programs get
/// it: no account holds the bit, `RIGHT_USERS` stands for it. A program that
/// lists it starts without it for anybody else, or under a parent that lacks
/// it, and has `net` to look.
pub const SERVICE_NETCONF: &str = "netconf";
/// The tag of a configurator's badge at the net door.
pub const NET_CONFIG_TAG: u16 = u16::from_le_bytes(*b"nc");

/// A configurator's badge at the net door: the pid under the `nc` tag.
pub const fn net_config_brand(pid: u64) -> u64 {
    (NET_CONFIG_TAG as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// The `accounts` service (2026-12-29): SRV.Auth's list of users, and changes
/// to it that the user confirms on the login program's screen (include/proto/users.nidl,
/// `PROPOSE`). For programs with windows, which get no `auth`: this one takes
/// no password. It rides the manager's `auth` door under a badge of its own
/// ([`accounts_app_brand`]); no account holds the bit, `RIGHT_AUTH` stands for
/// it. Left out like `netconf` for whoever may not have it.
pub const SERVICE_ACCOUNTS: &str = "accounts";

/// An app's badge at SRV.Auth for `accounts`: the pid under the `ac` tag.
pub const fn accounts_app_brand(pid: u64) -> u64 {
    (u16::from_le_bytes(*b"ac") as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// Whether `badge` may only look at the accounts and propose changes.
pub const fn is_accounts_app_brand(badge: u64) -> bool {
    badge >> 48 == u16::from_le_bytes(*b"ac") as u64
}

/// The `audio` service (2026-12-31): playing sound at srv-audio
/// (include/proto/audio.nidl). The manager holds the door from Init
/// ([`PM_AUDIO_BRAND`]) and mints each app its own badge
/// ([`audio_app_brand`]). No account holds the bit: `RIGHT_FS` stands for
/// it, which every account that may start programs has. A program without
/// it, or on a system without srv-audio, starts and is silent. Recording
/// will be a service of its own.
pub const SERVICE_AUDIO: &str = "audio";
/// The brand of the srv-audio door Init grants the manager for `audio`.
pub const PM_AUDIO_BRAND: u64 = u32::from_le_bytes(*b"sopm") as u64;

/// An app's own badge at srv-audio: the pid under the `so` tag (sound;
/// `au` is SRV.Auth's).
pub const fn audio_app_brand(pid: u64) -> u64 {
    (u16::from_le_bytes(*b"so") as u64) << 48 | (pid & 0xFFFF_FFFF_FFFF)
}

/// Services a system may do without: a program that lists one starts there
/// all the same, without it.
pub fn service_optional(service: &str) -> bool {
    matches!(service, SERVICE_PKG | SERVICE_INSTALL | SERVICE_NETCONF | SERVICE_ACCOUNTS | SERVICE_AUDIO)
}

/// The dictionary's bit for `fs` (the same bit `AUTH_OP_RIGHTS`
/// projects — the session owner's ceiling word and the manager's
/// dictionary share the alphabet).
pub const RIGHT_FS: u64 = 1;
/// The dictionary's bit for `net`.
pub const RIGHT_NET: u64 = 2;
/// The dictionary's bit for `timer`.
pub const RIGHT_TIMER: u64 = 4;
/// The dictionary's bit for `auth`.
pub const RIGHT_AUTH: u64 = 8;
/// The dictionary's bit for `media`.
pub const RIGHT_MEDIA: u64 = 16;
/// The dictionary's bit for `devices`.
pub const RIGHT_DEVICES: u64 = 32;
pub const RIGHT_WAYLAND: u64 = 64;
/// The dictionary's bit for `pkg`.
pub const RIGHT_PKG: u64 = 128;
/// The dictionary's bit for `install`.
pub const RIGHT_INSTALL: u64 = 256;
/// The dictionary's bit for `netconf` (never an account's).
pub const RIGHT_NETCONF: u64 = 512;
/// The dictionary's bit for `accounts` (never an account's).
pub const RIGHT_ACCOUNTS: u64 = 1024;
/// The dictionary's bit for `audio` (never an account's).
pub const RIGHT_AUDIO: u64 = 2048;
pub const SERVICE_COUNT: usize = 12;

/// The cap slot of a service's conveyance in the `LAUNCH` request
/// (`fs` rides caps[0] — the reads' own authority; the two optional
/// services ride the remaining slots in dictionary order).
pub fn service_slot(service: &str) -> Option<usize> {
    match service {
        SERVICE_FS => Some(0),
        SERVICE_NET => Some(2),
        SERVICE_TIMER => Some(3),
        _ => None,
    }
}

/// The dictionary's bit for a service word (`None` — not a word of
/// the dictionary; the manifest parse refuses it before this matters).
pub fn service_right(service: &str) -> Option<u64> {
    match service {
        SERVICE_FS => Some(RIGHT_FS),
        SERVICE_NET => Some(RIGHT_NET),
        SERVICE_TIMER => Some(RIGHT_TIMER),
        SERVICE_AUTH => Some(RIGHT_AUTH),
        SERVICE_MEDIA => Some(RIGHT_MEDIA),
        SERVICE_DEVICES => Some(RIGHT_DEVICES),
        SERVICE_WAYLAND => Some(RIGHT_WAYLAND),
        SERVICE_PKG => Some(RIGHT_PKG),
        SERVICE_INSTALL => Some(RIGHT_INSTALL),
        SERVICE_NETCONF => Some(RIGHT_NETCONF),
        SERVICE_ACCOUNTS => Some(RIGHT_ACCOUNTS),
        SERVICE_AUDIO => Some(RIGHT_AUDIO),
        _ => None,
    }
}

/// The rights word of a granted-services mask (the reply's audit
/// word: which services actually landed in the app's endowment).
pub fn mask_of(services: &[&str]) -> u64 {
    let mut mask = 0;
    for s in services {
        if let Some(bit) = service_right(s) {
            mask |= bit;
        }
    }
    mask
}

// ---------------------------------------------------------------------------
// The sidecar's shape
// ---------------------------------------------------------------------------

/// The fork that carries an image's sidecar (manifest text + signature
/// tail): the FS's named fork of the image file itself (native, or the
/// FS server's `.forks` emulation on FAT/ISO), read with `XGET` on the
/// image's own handle — the manifest travels with the file through
/// copy, rename and remove. `<image>.mf` beside it is the legacy home.
pub const MANIFEST_FORK: &str = "nomad.manifest";

/// One sidecar is one page — the FS transfer unit.
pub const SIDECAR_MAX: usize = 4096;
/// The raw Ed25519 signature tail's length.
pub const SIG_BYTES: usize = 64;
/// The manifest text's budget (the sidecar minus the signature).
pub const MANIFEST_MAX: usize = SIDECAR_MAX - SIG_BYTES;

// ---------------------------------------------------------------------------
// Variables (the `perm.*` facts the loader publishes)
// ---------------------------------------------------------------------------

/// `perm.signcheck` — the closed dictionary `on`/`off` (default
/// `on`): the signature gate's mode. `off` is the documented dev
/// mode — unsigned apps launch, the check skipped loudly.
pub const VAR_SIGNCHECK: &str = "perm.signcheck";
/// Stand only (2026-12-18): srv-keys faults once, on its first request
/// this many milliseconds after boot or later — an instance started
/// after that never does. Tests that a restarted server's clients are
/// served again (SERVER-IPC P1). Absent: never.
pub const VAR_CRASHTEST_MS: &str = "perm.crashtest_ms";
/// The signature dictionary's words.
pub const SIGNCHECK_ON: &str = "on";
pub const SIGNCHECK_OFF: &str = "off";
/// The verifying key's words (u64, little-endian across the four
/// facts = the 32-byte Ed25519 public key; absent = the compiled-in
/// dev key).
pub const VAR_KEY_W0: &str = "perm.key.w0";
pub const VAR_KEY_W1: &str = "perm.key.w1";
pub const VAR_KEY_W2: &str = "perm.key.w2";
pub const VAR_KEY_W3: &str = "perm.key.w3";

// ---------------------------------------------------------------------------
// Request / reply
// ---------------------------------------------------------------------------

/// One decoded request. The word meanings are per-opcode (the wire
/// shape is uniform — four data words, four cap slots).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: u64,
    /// The caller's correlation id (echoed in the reply).
    pub tag: u64,
    /// `LAUNCH`: the image file's handle in the caller's FS session.
    /// `KILL`/`STATUS`/`WAIT`/`RESPAWN`: the pid. Else zero.
    pub arg: u64,
    /// `LAUNCH`: the sidecar file's handle. `WAIT`: the flags word
    /// (`PM_WAIT_FLAG_NOHANG`). Else zero.
    pub arg2: u64,
    /// The request's four conveyed caps, normalized (0 = void):
    /// `LAUNCH`: `[fs_ep, purse, service_a, service_b]`.
    /// `SIGNAL` (v8): `[proc_ref, -, -, -]` — the cross-box authority.
    pub caps: [u64; 4],
}

impl Request {
    /// Encodes the request into the invocation payload (the client's
    /// side).
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = match self.opcode {
            PM_OP_LAUNCH | PM_OP_LAUNCH_TERMINAL | PM_OP_LAUNCH_PAD => [self.opcode, self.tag, self.arg, self.arg2],
            PM_OP_ARGV => [self.opcode, self.tag, self.arg, self.arg2],
            PM_OP_WAIT => [self.opcode, self.tag, self.arg, self.arg2],
            PM_OP_SIGNAL => [self.opcode, self.tag, self.arg, self.arg2],
            PM_OP_WATCH => [self.opcode, self.tag, self.arg, 0],
            PM_OP_INFO | PM_OP_NARROW => [self.opcode, self.tag, self.arg, self.arg2],
            PM_OP_LAUNCH_ATTR | PM_OP_RUNTIME | PM_OP_SETPGID | PM_OP_SETSID | PM_OP_GETPGID | PM_OP_STOPPED
            | PM_OP_PIPE_CREATE | PM_OP_PIPE_CAPS | PM_OP_PIPE_CLOSE | PM_OP_PIPE_PASS
            | PM_OP_FORK | PM_OP_GETPPID | PM_OP_FORK_STATUS | PM_OP_FILE_PASS | PM_OP_SOCK_PASS
            | PM_OP_MEMFD_CREATE | PM_OP_MEMFD_RESIZE | PM_OP_MEMFD_SIZE | PM_OP_MEMFD_MAP
            | PM_OP_MEMFD_CLOSE | PM_OP_MEMFD_PASS => {
                [self.opcode, self.tag, self.arg, self.arg2]
            }
            PM_OP_KILL | PM_OP_STATUS | PM_OP_RESPAWN | PM_OP_AUTHORIZE | PM_OP_UNWATCH | PM_OP_LIST => {
                [self.opcode, self.tag, self.arg, 0]
            }
            _ => [self.opcode, self.tag, 0, 0],
        };
        *caps = self.caps;
    }

    /// Decodes a delivered invocation (the four data slots and cap
    /// slots — the cap ids are already **the server's own** views:
    /// the kernel's cap transfer granted them into the callee's
    /// table). Zero cap slots normalize to `VOID_CAP`.
    pub fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        let opcode = data[0];
        Self {
            opcode,
            tag: data[1],
            arg: data[2],
            arg2: data[3],
            caps: [
                normalize(caps[0]),
                normalize(caps[1]),
                normalize(caps[2]),
                normalize(caps[3]),
            ],
        }
    }

    /// Whether the opcode is one this protocol defines.
    pub const fn known_opcode(&self) -> bool {
        matches!(
            self.opcode,
            PM_OP_LAUNCH
                | PM_OP_LAUNCH_TERMINAL
                | PM_OP_LAUNCH_PAD
                | PM_OP_KILL
                | PM_OP_STATUS
                | PM_OP_ARGV
                | PM_OP_RESPAWN
                | PM_OP_WAIT
                | PM_OP_SIGNAL
                | PM_OP_AUTHORIZE
                | PM_OP_WATCH_TICKET
                | PM_OP_WATCH
                | PM_OP_UNWATCH
                | PM_OP_LIST
                | PM_OP_INFO
                | PM_OP_NARROW
                | PM_OP_LAUNCH_ATTR
                | PM_OP_RUNTIME
                | PM_OP_SETPGID
                | PM_OP_SETSID
                | PM_OP_GETPGID
                | PM_OP_STOPPED
                | PM_OP_PIPE_CREATE
                | PM_OP_PIPE_CAPS
                | PM_OP_PIPE_CLOSE
                | PM_OP_PIPE_PASS
                | PM_OP_FORK
                | PM_OP_GETPPID
                | PM_OP_FORK_STATUS
                | PM_OP_FILE_PASS
                | PM_OP_SOCK_PASS
                | PM_OP_MEMFD_CREATE
                | PM_OP_MEMFD_RESIZE
                | PM_OP_MEMFD_SIZE
                | PM_OP_MEMFD_MAP
                | PM_OP_MEMFD_CLOSE
                | PM_OP_MEMFD_PASS
                | PM_OP_ARGV_RESET
                | PM_OP_LAUNCH_DESKTOP
                | PM_OP_EXIT
        )
    }
}

/// A zero cap slot means absent (a capability id of zero is the
/// caller's own and never names a granted cap here).
const fn normalize(cap: u64) -> u64 {
    match cap {
        0 => VOID_CAP,
        cap => cap,
    }
}

/// One reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The echoed request tag.
    pub tag: u64,
    /// `PM_OK` or one of the `PM_E_*` codes.
    pub status: u64,
    /// `LAUNCH`: the **pid** (v2 — the app's service-channel slot
    /// index; the child's doorbell badge and the death word's badge
    /// answer the same number). `STATUS`: alive (1/0). `WAIT`: the
    /// reaped flag (1 = a zombie answered, 0 = the child lives). An
    /// error's detail word rides here too.
    pub word0: u64,
    /// `LAUNCH`/`STATUS`: the granted-services mask (the audit word).
    /// `WAIT`: the raw **death word** (the kernel's own
    /// `TASK_DEATH_*|payload` — the kind in the top three bits, the
    /// exit code / vector in the low sixty; the caller's own decode).
    pub word1: u64,
    /// `LAUNCH` success: the proc-cap derivation riding caps[0] (a
    /// raw capability id, not a data word).
    pub proc_cap: u64,
}

impl Reply {
    pub const fn err(tag: u64, status: u64) -> Self {
        Self { tag, status, word0: 0, word1: 0, proc_cap: VOID_CAP }
    }

    /// A refusal whose detail word rides `word0` (the raw kernel word
    /// of a refused load step, the refused read's code).
    pub const fn err_detail(tag: u64, status: u64, detail: u64) -> Self {
        Self { tag, status, word0: detail, word1: 0, proc_cap: VOID_CAP }
    }

    /// `LAUNCH`'s success: the **pid** (the app's service-channel slot
    /// index — v2's word where v1 answered the task id), the granted
    /// mask, and the proc-cap derivation in caps[0].
    pub const fn launched(tag: u64, pid: u64, granted_mask: u64, proc_cap: u64) -> Self {
        Self { tag, status: PM_OK, word0: pid, word1: granted_mask, proc_cap }
    }

    /// `KILL`'s success.
    pub const fn killed(tag: u64) -> Self {
        Self { tag, status: PM_OK, word0: 0, word1: 0, proc_cap: VOID_CAP }
    }

    /// `STATUS`'s answer.
    pub const fn status(tag: u64, alive: u64, granted_mask: u64) -> Self {
        Self { tag, status: PM_OK, word0: alive, word1: granted_mask, proc_cap: VOID_CAP }
    }

    /// `WAIT`'s answer: `reaped` (1 = a zombie row answered and
    /// retired; 0 = the child lives, the poll word), and the raw
    /// **death word** (zero when `reaped` is — the kind rides the top
    /// three bits, the payload the low sixty; the CALLER decodes it
    /// onto its `W*` row).
    pub const fn waited(tag: u64, reaped: u64, death_word: u64) -> Self {
        Self { tag, status: PM_OK, word0: reaped, word1: death_word, proc_cap: VOID_CAP }
    }

    /// `WATCH_TICKET`'s success (v6): the issuer's pid and the ticket
    /// reference riding cap slot 0 (moved — the ticket carries no MINT).
    pub const fn ticket(tag: u64, pid: u64, ticket: u64) -> Self {
        Self { tag, status: PM_OK, word0: pid, word1: 0, proc_cap: ticket }
    }

    /// A two-word answer (`LIST`, `INFO`).
    pub const fn words(tag: u64, word0: u64, word1: u64) -> Self {
        Self { tag, status: PM_OK, word0, word1, proc_cap: VOID_CAP }
    }

    /// `WATCH`'s success (v6): the attested pid and the watch id.
    pub const fn watching(tag: u64, pid: u64, watch_id: u64) -> Self {
        Self { tag, status: PM_OK, word0: pid, word1: watch_id, proc_cap: VOID_CAP }
    }

    /// Encodes the reply into the return payload (the proc cap rides
    /// cap slot 0 on a launch).
    pub fn encode(&self, data: &mut [u64; 4], caps: &mut [u64; 4]) {
        *data = [self.tag, self.status, self.word0, self.word1];
        *caps = [self.proc_cap, VOID_CAP, VOID_CAP, VOID_CAP];
    }

    /// Decodes a reply from a return payload (the encode's mirror).
    pub const fn decode(data: &[u64; 4], caps: &[u64; 4]) -> Self {
        Self {
            tag: data[0],
            status: data[1],
            word0: data[2],
            word1: data[3],
            proc_cap: normalize(caps[0]),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn watch_events_route_as_death_words_and_stay_apart() {
        // Both event shapes carry a death kind bit (60..62): the server
        // loop's death branch picks them up, never the doorbell decode.
        let exec = pm_watch_exec_word();
        assert!(exec & (PM_DEATH_EXIT | PM_DEATH_KILL | PM_DEATH_FAULT) != 0);
        assert!(pm_watch_is_exec(exec));
        // A real exit status never reaches bit 59 (32-bit statuses).
        assert!(!pm_watch_is_exec(PM_DEATH_EXIT | 0xFFFF_FFFF));
        assert!(!pm_watch_is_exec(PM_DEATH_KILL));
        assert!(!pm_watch_is_exec(PM_DEATH_FAULT | 14));
        // The sink namespace bit is no death-kind bit's neighbour that
        // a word could confuse: it lives in the BADGE, not the word.
        assert_eq!(PM_WATCH_SINK_BADGE, 1 << 62);
        // The ticket and watch replies carry their words.
        let t = Reply::ticket(5, 0x1001, 0x77);
        let (mut d, mut c) = ([0u64; 4], [0u64; 4]);
        t.encode(&mut d, &mut c);
        assert_eq!((d[2], c[0]), (0x1001, 0x77));
        assert_eq!(Reply::watching(5, 0x1001, 3).word1, 3);
        let req = Request { opcode: PM_OP_WATCH, tag: 1, arg: PM_WATCH_FLAG_QUIESCE, arg2: 9, caps: [1, 2, 0, 0] };
        assert!(req.known_opcode());
        let (mut d, mut c) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut d, &mut c);
        assert_eq!(d, [PM_OP_WATCH, 1, PM_WATCH_FLAG_QUIESCE, 0], "arg2 is not a WATCH word");
    }

    #[test]
    fn the_words_are_stable() {
        assert_eq!(PM_OP_LAUNCH, 1);
        assert_eq!(PM_OP_KILL, 2);
        assert_eq!(PM_OP_STATUS, 3);
        assert_eq!(PM_OP_ARGV, 4);
        assert_eq!(PM_OP_RESPAWN, 5);
        assert_eq!(PM_OP_WAIT, 6);
        assert_eq!(PM_OP_SIGNAL, 7, "the park-and-signal round’s word");
        assert_eq!(PM_OP_AUTHORIZE, 8, "the loader split’s word");
        assert_eq!(PM_OP_WATCH_TICKET, 9, "the watch plane's words");
        assert_eq!(PM_OP_WATCH, 10);
        assert_eq!(PM_OP_UNWATCH, 11);
        assert_eq!(PM_E_BAD_TICKET, 13);
        assert_eq!(PM_OK, 0);
        assert_eq!(PM_E_SIGNATURE, 5);
        assert_eq!(PM_E_NO_SERVICE, 6);
        assert_eq!(PM_E_NO_TASK, 9);
        assert_eq!(PM_E_ARGS, 11);
        assert_eq!(PM_E_BAD_FRAME, 12, "the AUTHORIZE frame’s refusal");
        assert_eq!(PM_ARGV_MAX, 64 * 1024);
        assert_eq!(PM_DEATH_SUPPRESS, 1 << 63);
        assert_eq!(PM_DEATH_MASK, (1 << 60) - 1);
        assert_eq!(PM_VERSION, 20, "a fork with a terminal");
        assert_eq!(PM_OP_LAUNCH_DESKTOP, 40);
        assert_eq!(PM_OP_EXIT, 41);
        let (a, b) = memfd_map_words(0x12_3456, 5, 0x1_0000, 0x7FFF_F000_0000, 0x1000_0000);
        assert_eq!(memfd_map_unpack(a, b), (0x12_3456, 5, 0x1_0000, 0x7FFF_F000_0000, 0x1000_0000));
        assert_eq!(PM_OP_SOCK_PASS, 32, "31 is kept for the plugin gate");
        assert_eq!(PM_PID_FIRST, 0x1000, "the manager's first pid");
        assert_eq!(PM_PID_MAX, 0x7FFF_FFFF, "the wrap word (C's pid_t)");
        assert_eq!(PM_WAIT_FLAG_NOHANG, 1);
        assert_eq!(PM_WAIT_FLAG_PARK, 2);
        assert_eq!(PM_WAIT_PARKED, 1);
        assert_eq!(PM_SIGNAL_MARK, 1 << 63);
        assert_eq!(pm_signal_number(pm_signal_word(15)), 15);
        assert_eq!(pm_signal_word(9) & PM_SIGNAL_MARK, PM_SIGNAL_MARK);
        assert_eq!(PM_SERVICE_BRAND, u32::from_le_bytes(*b"psrv") as u64);
        assert_eq!(PM_GATE_BRAND, u32::from_le_bytes(*b"pgsv") as u64);
        assert_eq!(APP_SERVICE_BRAND, u32::from_le_bytes(*b"apsv") as u64);
        assert_eq!(PM_BRAND_DEATH, u32::from_le_bytes(*b"pmex") as u64);
        assert_eq!(PM_AUTH_VERIFIED, 1);
        assert_eq!(PM_AUTH_UNSIGNED, 2);
        assert_eq!(PM_AUTH_REFUSED, 3);
    }

    #[test]
    fn the_dictionary_maps_words_to_slots_and_bits() {
        assert_eq!(service_slot(SERVICE_FS), Some(0));
        assert_eq!(service_slot(SERVICE_NET), Some(2));
        assert_eq!(service_slot(SERVICE_TIMER), Some(3));
        assert_eq!(service_slot("audio"), None, "not a word of the dictionary");
        assert_eq!(service_right(SERVICE_FS), Some(RIGHT_FS));
        assert_eq!((service_right(SERVICE_PKG), service_slot(SERVICE_PKG)), (Some(RIGHT_PKG), None));
        assert_eq!((service_right(SERVICE_INSTALL), service_slot(SERVICE_INSTALL)), (Some(RIGHT_INSTALL), None));
        assert_eq!(mask_of(&[SERVICE_FS, SERVICE_TIMER]), RIGHT_FS | RIGHT_TIMER);
        assert_eq!(mask_of(&[]), 0);
    }

    #[test]
    fn requests_round_trip_the_invocation_payload() {
        let req = Request {
            opcode: PM_OP_LAUNCH,
            tag: 0xC0FFEE,
            arg: 7,   // the image handle
            arg2: 9,  // the sidecar handle
            caps: [0x40, 0x51, 0x62, VOID_CAP],
        };
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        req.encode(&mut data, &mut caps);
        assert_eq!(data, [PM_OP_LAUNCH, 0xC0FFEE, 7, 9]);
        assert_eq!(caps, [0x40, 0x51, 0x62, VOID_CAP]);
        // The decode is the encode's mirror; a zero cap slot is void.
        let back = Request::decode(&data, &[0x40, 0x51, 0, 0]);
        assert_eq!(back.caps, [0x40, 0x51, VOID_CAP, VOID_CAP]);
        assert!(back.known_opcode());
        // KILL carries the pid in the first argument slot.
        let k = Request { opcode: PM_OP_KILL, tag: 1, arg: 12, arg2: 0, caps: [VOID_CAP; 4] };
        k.encode(&mut data, &mut caps);
        assert_eq!(data, [PM_OP_KILL, 1, 12, 0]);
        assert!(!Request { opcode: 0xFF, tag: 0, arg: 0, arg2: 0, caps: [VOID_CAP; 4] }.known_opcode());
        // The process words: ARGV rides its two blob words, WAIT its
        // pid and flags, RESPAWN its pid.
        let a = Request { opcode: PM_OP_ARGV, tag: 7, arg: 0x4142_4344_4546_4748, arg2: 0x5152, caps: [VOID_CAP; 4] };
        a.encode(&mut data, &mut caps);
        assert_eq!(data, [PM_OP_ARGV, 7, 0x4142_4344_4546_4748, 0x5152]);
        let w = Request { opcode: PM_OP_WAIT, tag: 8, arg: 0x21, arg2: PM_WAIT_FLAG_NOHANG, caps: [VOID_CAP; 4] };
        w.encode(&mut data, &mut caps);
        assert_eq!(data, [PM_OP_WAIT, 8, 0x21, PM_WAIT_FLAG_NOHANG]);
        let r = Request { opcode: PM_OP_RESPAWN, tag: 9, arg: 0x21, arg2: 0, caps: [VOID_CAP; 4] };
        r.encode(&mut data, &mut caps);
        assert_eq!(data, [PM_OP_RESPAWN, 9, 0x21, 0]);
        assert!(a.known_opcode() && w.known_opcode() && r.known_opcode());
        // The loader split's word: the AUTHORIZE consult rides its
        // frame cap (the conveyed permgate record), no data words
        // beyond the op and the tag.
        let z = Request {
            opcode: PM_OP_AUTHORIZE,
            tag: 10,
            arg: 0,
            arg2: 0,
            caps: [0x77, VOID_CAP, VOID_CAP, VOID_CAP],
        };
        z.encode(&mut data, &mut caps);
        assert_eq!(data, [PM_OP_AUTHORIZE, 10, 0, 0]);
        assert_eq!(caps[0], 0x77);
        assert!(z.known_opcode());
    }

    #[test]
    fn replies_encode_their_words_and_cap() {
        let (mut data, mut caps) = ([0u64; 4], [0u64; 4]);
        Reply::launched(5, 0x21, RIGHT_FS | RIGHT_NET, 0x99).encode(&mut data, &mut caps);
        assert_eq!(data, [5, PM_OK, 0x21, RIGHT_FS | RIGHT_NET]);
        assert_eq!(caps, [0x99, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(
            Reply::decode(&data, &caps),
            Reply::launched(5, 0x21, RIGHT_FS | RIGHT_NET, 0x99)
        );
        // WAIT answers the reaped flag and the raw death word (the
        // kind in the top bits — here a TASK_DEATH_EXIT|3 shape).
        Reply::waited(7, 1, (1 << 60) | 3).encode(&mut data, &mut caps);
        assert_eq!(data, [7, PM_OK, 1, (1 << 60) | 3]);
        assert_eq!(caps, [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(Reply::decode(&data, &caps).word1, (1 << 60) | 3);
        // An error's cap slot is void; the decode of a zero slot too.
        Reply::err_detail(6, PM_E_RESOURCES, 0x1F3).encode(&mut data, &mut caps);
        assert_eq!(caps, [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP]);
        assert_eq!(Reply::decode(&data, &[0, 0, 0, 0]).status, PM_E_RESOURCES);
    }

    #[test]
    fn the_sidecar_budgets_are_coherent() {
        assert_eq!(MANIFEST_MAX + SIG_BYTES, SIDECAR_MAX);
        assert_eq!(SIG_BYTES, 64, "the raw Ed25519 signature length");
    }
}
