# Fixed-buffer zero-copy sends: kernel behaviour and configuration

Status: reference, written 2026-11-20 (#841, #987, #989, #991). It lists
the kernel behaviour that decides whether a zero-copy send can name a
registered buffer, what ringline does about each, the settings involved, and
the send shapes an application needs to benefit.

Sources: the kernel versions named (from reading kernel source before the
owner's 2026-12-07 rule; not verified by measurement), except where a
measurement is cited; the probe's results in the table under "The probe", run
in SystemsLab guests; and the measurements cited. The kernels listed "with the
charge fix" are images patched on 2026-11-17 to charge each segment its length,
before the fix below was posted. Both remove the overcharge. The posted fix
charges the whole pages a segment touches, so the patched images charge less for
any send that does not start and end on a page boundary: a 4096-byte send at an
offset that is not page-aligned one page less, a 20-byte guard 20 bytes instead
of a page. The probe's send is one aligned page, which both charge the same. A
distribution kernel can carry any of these changes, or lack them, under any
version number, which is why ringline probes the running kernel instead of
reading its version.

## What a fixed-buffer send saves

A zero-copy send from plain iovecs (`SENDMSG_ZC`) makes the kernel look up
and pin the pages of each send. A send that
names a registered buffer (`IORING_RECVSEND_FIXED_BUF` with `buf_index`)
takes the pages from the buffer, which was pinned when it was registered,
and sends from them.

In a cache server's GET replies, perf profiles (one run per arm at 16,000 and
56,000 bytes; #993) showed `zerocopy_fill_skb_from_iter` at 7.4–7.7% inclusive
of the server's samples, and absent with fixed sends. That this symbol is the
page lookup and pinning described above is from reading kernel source before the
owner's 2026-12-07 rule; not verified by measurement. At 56,000 bytes, on a
link-bound 40 Gb/s bond, sending from a registered buffer cut server CPU per GB
sent by 3.4% (four runs a side; a prototype of the path #987 later added, on a
7.3 kernel patched to charge each segment its length). At 16,000 bytes the
difference was inside the run-to-run spread.

## Kernel behaviour

### Which sends take the flag

| Opcode | Takes `IORING_RECVSEND_FIXED_BUF` from | ringline uses it for |
|---|---|---|
| `SEND_ZC` | Linux 6.0 | a send of one guard |
| `SENDMSG_ZC` | Linux 6.15 (6.14 refuses it with `EINVAL`) | a send of several guards |

A fixed `SENDMSG_ZC` takes one `buf_index`, and every iovec must lie inside
that registered buffer, and the send fails with `EFAULT` otherwise (from
reading kernel source before the owner's 2026-12-07 rule; not verified by
measurement). A send whose parts lie in two regions, or that has a copy
part (a copy part lives in ringline's send pool, which is not registered),
cannot name a buffer.

### The size of one registered buffer

| Kernel | Largest registered buffer |
|---|---|
| up to 7.1 (6.18 LTS, 7.0.y, 7.1.y included) | 1 GiB |
| 7.2 and later | 1 TiB (b4e41050b212) |

None of 6.1.y (6.1.192), 6.6.y (6.6.162), 6.12.y (6.12.118), 6.18.y
(6.18.64), 7.0.y (7.0.14) or 7.1.y (7.1.13) has the raise. A region larger than 1 GiB is refused before 7.2, so an
application with a larger arena registers it as several regions there, and
a send can name only one of them.

### Folio coalescing and the send-buffer charge

From Linux 6.3 (57bebf807e2a), a registered buffer that lies inside one
large folio (a transparent huge page or a hugetlb page) is stored as one
segment for the folio; from 6.12 (a8edbb424b13), a buffer spanning several
large folios is stored as one segment per folio. This makes registering a
buffer on huge pages much cheaper (see below), and it exposes a fault in how
a send from such a buffer is charged to the socket.

On the affected kernels the charge to the socket's send buffer for a send from
a coalesced buffer depends on the offset in the folio, not in a page (from
reading kernel source before the owner's 2026-12-07 rule; not verified by
measurement). The probe measures the charge as the change in the bytes
queued in the send buffer (`SO_MEMINFO`): a 4 KiB send near the end of a 2 MiB
page is charged about 2 MiB. The socket's send buffer then fills after a few
sends: over 10 GbE,
16 KiB sends from a THP-backed registered region ran at 1.9 Gb/s instead of
9.4. With 4 KiB pages the probe measured the charge as correct on Debian
6.12 and kernel.org 7.3.4.

| Kernel | One-folio buffer | Buffer over several folios |
|---|---|---|
| 6.1 (Debian) | correct | correct |
| 6.6.13, 6.8.0-142 (Ubuntu), 6.11.10 | overcharged | correct |
| 6.12.116, 6.18.15, 7.1.13, 7.2.12, 7.3.4, 7.4.0-rc2 | overcharged | overcharged |

The report, with a reproducer:
<https://lore.kernel.org/io-uring/CAC+fX10wVVSqGnfCg+aazorsCxB34sUDV-XJiBPd6R3Kuqc-7Q@mail.gmail.com/>.
The fix, which charges the whole pages the segment touches as the iovec path
does, was posted on 2026-11-19 and is not merged as of
2026-11-20:
<https://lore.kernel.org/io-uring/20261119232935.1708458-1-thiery.louis@gmail.com/>.
It is marked for stable.

With the fix, each segment is charged in whole pages, so a 20-byte
header and a 7-byte trailer sent as their own guards are each charged a
page, as the same parts are from plain iovecs.

### Huge pages and registration cost

Registering a buffer on 4 KiB pages stores one entry per page; a buffer on
huge pages, coalesced, stores one per folio. A buffer that mixes page sizes
is not coalesced and registers one entry per
4 KiB page: 262,144 per GiB, against 512 on 2 MiB pages. An application that registers a
large region should have it entirely on huge pages, or entirely not.

Up to 7.1, each region on huge pages registers more slowly than the one
before, because the accounting of a huge page scans the entries already
registered on the ring. From 7.2 (df0a52537c0f) the ring keeps a table of the
huge pages it has charged, and the cost no longer grows with what the ring
holds (both statements from reading kernel source before the owner's
2026-12-07 rule; not verified by measurement).

### `RLIMIT_MEMLOCK`

A registered buffer's pages are charged to the user's `RLIMIT_MEMLOCK` on
each ring that registers it, unless the process holds `CAP_IPC_LOCK`. A huge
page already charged on that ring is not charged again; a 4 KiB page is
charged on every registration, so registering the same memory twice
over 4 KiB pages doubles its charge. Rings themselves are charged from 6.14
until 7.3 removed it (b59cabf9b4ac), with stable exceptions;
`memlock::kernel_charges_rings` (`ringline/src/memlock.rs`) tests the
running kernel.

## What ringline does

### The probe

`ringline/src/backend/uring/fixed_send.rs` decides, once per process, whether
each kind of fixed send is used, for two kinds of region: one in base pages
only, and any other. It maps two buffers, four base pages advised
`MADV_NOHUGEPAGE` before they are touched and a 2 MiB transparent huge page,
registers both on a ring of its own, and on loopback connections whose receiver
does not read compares the change in the bytes queued in the send buffer
(`SO_MEMINFO`) across a 4 KiB send from plain iovecs with the same send from
each buffer's last page as a fixed `SEND_ZC` and, when that passes, as a fixed
`SENDMSG_ZC`. A fixed send that is charged within a page of the plain one
passes; one charged about the folio's size more is the fault above. Sends from
base pages passed on every kernel measured, with and without the fix (`Enabled`
in the base-pages column of "Measured results" below); other kernels are not
measured.

A region is in base pages only when, at its registration (or at launch, for
`registered_regions`), `/proc/self/smaps` shows every mapping that overlaps
it to be private anonymous memory (inode 0) with `nh` (`MADV_NOHUGEPAGE`)
and not `ht` (hugetlb) in `VmFlags`, and no PMD-mapped huge page
(`AnonHugePages`, `ShmemPmdMapped`, `FilePmdMapped` all 0). smaps does not
show smaller multi-page folios (mTHP), and `MADV_NOHUGEPAGE` stops new ones
without splitting those already faulted in, so advise the memory before it
is first touched. No region counts as base pages while a size of those
folios is set to `always`
(`/sys/kernel/mm/transparent_hugepage/hugepages-<size>kB/enabled`, or
`inherit` with the top-level `enabled` at `always`): memory touched before
it was advised may hold such folios, and smaps does not show them. On a
kernel built without transparent huge pages, where `MADV_NOHUGEPAGE` fails
with `EINVAL`, `nh` is not required. The kernel builds smaps by walking the
page tables of every mapping, so a read takes longer the more memory the
process has mapped: about 13.5 ms per GiB, measured with one 50 GiB mapping
on Linux 7.1 (RINGLINE-141, SystemsLab experiment
01a2b848-0a7d-7124-5b1a-264daa8020ae), where registering it as 50 regions of
1 GiB took 31.5 s when each registration read smaps. `register_region` keeps
the read. A region whose mappings each hold a region registered with the
same runtime since its last `unregister_region`, and that `/proc/self/maps`
shows unchanged since the read, is decided from the kept copy when the kernel
shows each of those mappings as the copy does, up to the first the copy shows
not in base pages:

- advised `MADV_NOHUGEPAGE` or not: `madvise(MADV_COLLAPSE)` over one page at
  the start of a PMD-aligned block in the mapping. The kernel clamps the range
  to whole huge pages, which leaves none, so nothing is collapsed. On Linux
  7.2.12 it failed with `EINVAL` on an advised mapping and succeeded on one
  not advised, also when that mapping was mlocked, advised `MADV_MERGEABLE`,
  `MADV_DONTFORK`, `MADV_WIPEONFORK` or `MADV_DONTDUMP`, held guard pages, or
  was registered with userfaultfd; it collapsed nothing while a collapse of a
  whole block in the same mapping succeeded. It also fails with `EINVAL`
  everywhere after `PR_SET_THP_DISABLE`, on a mapping not yet touched and on one that holds no
  whole aligned block, so each registration first tries it on a scratch
  mapping, with and without the advice, once, and a mapping with no aligned
  block is read again. A registration that reuses the copy so makes four
  `madvise` calls for its first mapping — three `MADV_COLLAPSE` and the
  scratch mapping's `MADV_NOHUGEPAGE` — and one for each further mapping. On
  a Linux 7.2.12 development host with 32 CPUs one call took about 0.7 µs
  while the host was idle, and averaged 56–199 µs, with maxima of 23–35 ms,
  while 16 threads faulted memory in. A mapping asked about holds a registered region, whose
  registration faulted its pages in.
- holding a PMD-mapped huge page or not: the `PAGEMAP_SCAN` ioctl (Linux 6.7)
  for `PAGE_IS_HUGE`, at every registration that reuses the copy. For a
  mapping the copy shows advised and with no huge page, the scan covers the
  part of the mapping in the region being registered; for one it shows with
  huge pages, it covers the whole mapping and stops at the first huge page;
  an unadvised mapping is not scanned. The scan walks the page tables of its
  range only: 7.2 ms for an 8 GiB mapping in base pages where a read of
  smaps took 80 ms, and 0.85–1.07 ms per GiB, both on a Linux 7.2.12
  development host with 32 CPUs. A huge page that only part of the
  range overlaps is reported. A count of huge pages allocated
  (`thp_fault_alloc`, `thp_collapse_alloc` in `/proc/vmstat`) cannot stand in
  for the scan: huge pages moved into the mapping by `mremap(MREMAP_FIXED)`
  or `UFFDIO_MOVE` raise neither. The scan also reports the huge zero page,
  which `AnonHugePages` does not count: for a mapping the copy shows in base
  pages it can cause a read that was not needed, and for one the copy shows
  with huge pages it can keep a "not in base pages" answer a new read would
  not give.

Otherwise, or where a check cannot be made, smaps is read again. So a mapping
registered in pieces is read once. A region is decided from the kept copy as
in base pages only if the scan of the region finds no PMD-mapped huge page;
huge pages put since the read into another part of the mapping are not
checked, and a new read would decide the region not in base pages, since
smaps counts huge pages per mapping. A layout that registers many separate
mappings still reads smaps in full for each mapping's first region.
`Runtime::region_fixed_buffer_sends(id)` gives the result
that applies to a region; `Runtime::fixed_buffer_sends()` gives the result
for regions not in base pages only.

| Result (`FixedBufferSends`) | Meaning | Sends that name the buffer |
|---|---|---|
| `Enabled { multi_guard: true }` | both fixed opcodes are taken and charged correctly | one guard and several guards |
| `Enabled { multi_guard: false }` | `SEND_ZC` passes; `SENDMSG_ZC` is refused (before 6.15) or fails | one guard |
| `Overcharged` | the kernel has the charge fault | none |
| `Unsupported` | the mio backend, or `SEND_ZC` refuses the flag | none |
| `Inconclusive(reason)` | the probe could not decide: for example, no huge page for its buffer (this leaves the base-page result measured), no `RLIMIT_MEMLOCK` room, or measurements that kept failing | none |
| `Disabled` | `ConfigBuilder::fixed_buffer_sends(false)` on io_uring | none |

Measured results:

| Kernel | Other regions | Regions in base pages |
|---|---|---|
| Debian 6.12 | `Overcharged` | `Enabled { multi_guard: false }` |
| Debian 6.12 with the charge fix | `Enabled { multi_guard: false }` | `Enabled { multi_guard: false }` |
| kernel.org 7.3.4 | `Overcharged` | `Enabled { multi_guard: true }` |
| kernel.org 7.3.4 with the charge fix | `Enabled { multi_guard: true }` | `Enabled { multi_guard: true }` |

The probe runs at the first launch with `registered_regions`, the first
`Runtime::register_region`, or the first `Runtime::fixed_buffer_sends` or
`Runtime::region_fixed_buffer_sends`, whichever comes first, and that call
blocks while it runs. It makes at most fifteen sends, each of whose socket
and ring waits are bounded at about 11 s, so about 165 s in all: up to three
tries at the plain send, and for each buffer up to three at the `SEND_ZC`
and three at the `SENDMSG_ZC`. Allocating its huge page (memory compaction)
and reading `/proc/self/smaps` are not bounded. Its duration has not been
measured. Until it has run, each launch raises the soft `RLIMIT_MEMLOCK` to
cover it when the hard limit allows, and otherwise keeps it from running.

The probe logs its two results at `debug` through the `log` crate. Each
registration with the setting on then logs one line for its region saying
whether the region's sends name its buffer, for which sends, and if not why,
with the result's name (for example `region 2 (4294967296 bytes, not shown to
be in base pages): fixed-buffer sends off: this kernel does not have the fix
to how they are charged to the socket (Overcharged); …`): at `debug` when
they do, and when they do not at `warn` for the first region of its kind in
the process and at `debug` after that. Nothing is printed unless the
application installs a logger. The probe also sets the gauges
`ringline/ring/fixed_buffer_sends` (regions not in base pages only) and
`ringline/ring/fixed_buffer_sends_base_pages`: 0 when no fixed send is used
(the probe has not run, or did not pass), 1 for sends of one guard, 2 for
sends of one or several guards. A kernel upgrade that carries the charge fix
changes the result without a code change, and the lines and the gauges show
it.

### The send path

In `SendBuilder::build_with_guards`, a send whose parts are all guards in
one registered region, when the setting is on and the probe passed that kind
of send for the region's kind (base pages only, or not), goes out as a fixed
`SEND_ZC` (one guard) or a fixed `SENDMSG_ZC` (several), counted in
`ringline/ring` `op=send_fixed_buffer`. Everything else uses plain iovecs,
or for TLS is encrypted into pool slots: a send with a copy part, guards in
several regions or outside any, a send on a Unix-domain or TLS connection. A
guarded send below `send_zc_threshold`, or of any size on a connection whose
zero-copy sends the kernel reported copying (`IORING_NOTIF_USAGE_ZC_COPIED`,
#842), is gathered into one pool slot and copied, unless the pool has no free
slot or the send does not fit one slot; it then goes out zero-copy like any
other. A fixed send that the kernel
returns short or refuses with `EAGAIN` is resent from plain iovecs.

A guard-only send from one region holds that region's slot from the call
that submits it until its completion resolves, including while it waits in
the connection's send queue. `Runtime::unregister_region` before such a send
is submitted makes it fail with `EFAULT` and closes the connection.

### Settings

| Setting | Effect here |
|---|---|
| `ConfigBuilder::fixed_buffer_sends` (default `true`) | turns the probe and fixed sends on; `false` keeps launch from touching `RLIMIT_MEMLOCK` for the probe; the mio backend ignores it |
| `ConfigBuilder::registered_regions`, `max_registered_regions`, `Runtime::register_region` | the regions a guard can name (`SendGuard::region`) |
| `ConfigBuilder::send_zc_threshold` (default 4096) | a guarded send below it — or of any size once the kernel reported copying one of the connection's zero-copy sends — is gathered into one pool slot and copied, unless the pool has no free slot or the send does not fit one slot; then it goes out zero-copy |
| `ConfigBuilder::send_slab_slots` (default 512) | each zero-copy send holds an entry until its notification; an application staging per-send memory can size it from this |
| `ConfigBuilder::zero_copy_hold_cap` (default 16) | once the send slab is over half used, a guarded send on a connection holding that many entries is refused, not copied |

## Send shapes that benefit

Only a send whose every part is a guard in one region names a buffer, so an
application lays out what it sends to match:

- Store each reply with its framing beside the value, so the reply is one
  guard (for example a RESP bulk string, `$<len>\r\n<value>\r\n`). A fixed
  `SEND_ZC` takes it from Linux 6.0.
- Copy each reply's header and trailer into staging memory that lies in the
  same region as the value, and send three guards. A fixed `SENDMSG_ZC`
  takes it from 6.15. One way to get the staging memory into the region
  without changing how the value store is allocated: reserve address space
  for the store and the staging area (one `PROT_NONE` mapping), map the
  store's memfd a second time into the front of it with `MAP_FIXED`, map
  the staging area after it, and register that range. The second mapping
  shows the same pages, and a value's guard points into it, since the kernel
  checks addresses against the registered range. Put the staging area on the
  store's page size, or the range is not coalesced. A staging slot is safe to
  reuse when the send's guards drop, which ringline does after the
  notification. This layout has not been measured.
- Before 7.2, keep each region to 1 GiB, with its own staging for the
  values in it.
- On a kernel without the charge fix, put the memory a reply is sent from in
  base pages: allocate it as private anonymous memory, advise it
  `MADV_NOHUGEPAGE` before it is first touched, and keep the staging area in
  the same mapping. Such a region takes the probe's base-page result, which
  is `Enabled` wherever the kernel takes the flag, unless the probe could
  not decide. A region in base pages registers
  one entry per 4 KiB page, 262,144 per GiB (see "Huge pages and
  registration cost"), so this suits buffers of moderate size, such as the
  slots a disk read lands in, more than a value store of many GiB.

Sends from a region not in base pages only name its buffer where the
probe's other result passes, which today means a kernel carrying the charge
fix. With transparent huge pages unavailable that result is `Inconclusive`,
and the base-page result is still measured.
