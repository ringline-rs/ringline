//! Reading `/proc/self/smaps` for what a range of memory is mapped with, and
//! the kernel's transparent huge page settings.

use std::path::Path;
#[cfg(not(target_os = "hermit"))]
use std::sync::OnceLock;

/// The kernel's transparent huge page settings.
const THP: &str = "/sys/kernel/mm/transparent_hugepage";

/// Whether every byte of `start..start + len` is mapped by private anonymous
/// memory that `/proc/self/smaps` shows cannot be in huge pages: each mapping
/// that overlaps the range has inode 0, carries `nh` (`MADV_NOHUGEPAGE`) and
/// not `ht` (hugetlb) in `VmFlags`, and has no PMD-mapped huge page
/// (`AnonHugePages`, `ShmemPmdMapped` and `FilePmdMapped` all 0). A gap in
/// the range, or an empty range, is not. Without `thp` (a kernel built
/// without transparent huge pages, where `MADV_NOHUGEPAGE` fails and `nh`
/// never appears), `nh` is not required.
///
/// `smaps` shows PMD-mapped huge pages but not smaller multi-page folios
/// (mTHP). `MADV_NOHUGEPAGE` stops new ones, and does not split those already
/// faulted in, so the range must be advised before it is first touched.
pub(crate) fn base_pages_in(smaps: &str, start: usize, len: usize, thp: bool) -> bool {
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    if len == 0 {
        return false;
    }
    let mut covered = start;
    for m in mappings(smaps) {
        if m.end <= start || m.start >= end {
            continue;
        }
        if m.start > covered || !m.base_pages(thp) {
            return false;
        }
        covered = covered.max(m.end);
        if covered >= end {
            return true;
        }
    }
    false
}

/// The `AnonHugePages` of every mapping that overlaps `start..start + len`,
/// in KiB, summed. A mapping that extends past the range counts in full, so
/// the range should be a mapping of its own. The send pool's mapping may
/// merge with an adjacent worker's huge-page pool, so a figure for a pool
/// covers the mapping that holds it.
#[allow(dead_code)] // used by the io_uring driver only
pub(crate) fn anon_huge_kib_in(smaps: &str, start: usize, len: usize) -> u64 {
    let end = start.saturating_add(len);
    let mut total = 0;
    let mut inside = false;
    for line in smaps.lines() {
        if let Some((vstart, vend, _)) = parse_header(line) {
            inside = vend > start && vstart < end;
            continue;
        }
        if !inside {
            continue;
        }
        if let Some(v) = line.strip_prefix("AnonHugePages:") {
            total += v
                .split_ascii_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    total
}

/// One mapping of an smaps text: its addresses and inode from the header,
/// and what its field lines show.
struct Mapping {
    start: usize,
    end: usize,
    inode: u64,
    /// `nh` in `VmFlags`.
    no_huge: bool,
    /// `ht` in `VmFlags`.
    hugetlb: bool,
    /// `AnonHugePages`, `ShmemPmdMapped` or `FilePmdMapped` is not 0.
    pmd_mapped: bool,
}

impl Mapping {
    /// What [`base_pages_in`] requires of each mapping it covers a range
    /// with.
    fn base_pages(&self, thp: bool) -> bool {
        self.inode == 0 && !self.hugetlb && !self.pmd_mapped && (self.no_huge || !thp)
    }
}

/// The mappings of an smaps text, in order.
fn mappings(smaps: &str) -> impl Iterator<Item = Mapping> + '_ {
    let mut lines = smaps.lines().peekable();
    std::iter::from_fn(move || {
        loop {
            let header = lines.next()?;
            let Some((start, end, inode)) = parse_header(header) else {
                continue;
            };
            let mut m = Mapping {
                start,
                end,
                inode,
                no_huge: false,
                hugetlb: false,
                pmd_mapped: false,
            };
            // The mapping's field lines, up to the next header.
            while let Some(line) = lines.next_if(|l| parse_header(l).is_none()) {
                if let Some(flags) = line.strip_prefix("VmFlags:") {
                    for flag in flags.split_ascii_whitespace() {
                        m.no_huge |= flag == "nh";
                        m.hugetlb |= flag == "ht";
                    }
                } else if let Some((name, value)) = line.split_once(':')
                    && matches!(name, "AnonHugePages" | "ShmemPmdMapped" | "FilePmdMapped")
                    && value.trim().trim_end_matches("kB").trim() != "0"
                {
                    m.pmd_mapped = true;
                }
            }
            return Some(m);
        }
    })
}

/// What the process's mappings are now, as far as the kept copy's answer
/// depends on it and `/proc/self/maps` does not show it. Each answer is
/// `None` when it cannot be had, and the caller then reads smaps again.
pub(crate) trait Live {
    /// Whether any page of `start..end` is in a PMD-mapped huge page (or
    /// the huge zero page).
    fn pmd_mapped(&self, start: usize, end: usize) -> Option<bool>;
    /// Whether the mapping `start..end`, which holds a registered region,
    /// carries `MADV_NOHUGEPAGE`.
    fn no_huge(&self, start: usize, end: usize) -> Option<bool>;
}

/// A copy of `/proc/self/smaps` kept for deciding several ranges in turn.
///
/// The kernel builds smaps by walking the page tables of every mapping, so a
/// read takes about 13.5 ms per GiB the process has mapped (RINGLINE-141,
/// 50 GiB in one mapping on Linux 7.1); `/proc/self/maps`, which lists the
/// same mappings without walking their pages, does not. A range is decided
/// from the kept copy when each mapping that overlaps it holds a range
/// registered since the last [`clear`](Self::clear) (an anchor), `maps`
/// shows the same mappings overlapping it as the copy does, line for line
/// (addresses, permissions, offset, device, inode and path), and [`Live`]
/// shows each of those mappings, up to the first the copy shows not in base
/// pages, as the copy does: with `MADV_NOHUGEPAGE` or without, and, for a
/// mapping the copy shows with no PMD-mapped huge page, with none in the
/// part of it that overlaps the range. Otherwise the range is decided from a
/// new read. So a range is decided from the kept copy as in base pages only
/// if a scan of the range finds no PMD-mapped huge page; huge pages put
/// since the read into a part of the mapping outside the range are not
/// checked, and a new read would decide the range not in base pages.
///
/// The anchors are what make a line that has not changed mean the mapping
/// has not been replaced: a mapping can be unmapped and a new one mapped
/// with the same line, but not one that holds registered memory. The caller
/// keeps that memory mapped until it unregisters the region or the runtime
/// has fully shut down (`Runtime::register_region`'s contract), so an
/// anchor is sound only until one of the two happens:
/// [`clear`](Self::clear) runs whenever a region is unregistered, and each
/// runtime has its own cache (`RegionRegistrar::smaps`), which ends with it.
///
/// Huge page advice (`MADV_HUGEPAGE`, `MADV_NOHUGEPAGE`, `MADV_COLLAPSE`)
/// changes a mapping without changing its line: advice over the whole of a
/// mapping changes its `VmFlags` in place, and advice over part of it, undone
/// after huge pages were faulted in there, splits the mapping and merges it
/// back with the same line, and huge pages can arrive without changing it
/// either, by a fault, a collapse, `mremap` moving huge pages in, or
/// `UFFDIO_MOVE`. [`Live`] sees the advice, and the huge pages in the range
/// it scans.
#[derive(Default)]
pub(crate) struct Cache {
    smaps: Option<String>,
    /// `start..end` of each range registered since the last `clear`.
    anchors: Vec<(usize, usize)>,
}

impl Cache {
    pub(crate) const fn new() -> Self {
        Cache {
            smaps: None,
            anchors: Vec::new(),
        }
    }

    /// The smaps text to decide `start..start + len` from: the kept copy,
    /// when `maps` (the text of `/proc/self/maps`, read before this call) is
    /// given, shows the same mappings overlapping the range as the copy, each
    /// of them holds an anchor, and `live` shows them as the copy does (see
    /// the type's docs); otherwise `read()`, which is kept for the next call.
    /// `thp` is whether the kernel has transparent huge pages, as
    /// [`base_pages_in`] takes it. `None` when `read` fails.
    pub(crate) fn smaps_for(
        &mut self,
        maps: Option<&str>,
        start: usize,
        len: usize,
        thp: bool,
        live: &impl Live,
        read: impl FnOnce() -> Option<String>,
    ) -> Option<&str> {
        let end = start.saturating_add(len);
        let current = match (&self.smaps, maps) {
            (Some(kept), Some(maps)) => {
                let mut mappings = overlapping(kept, start, end).peekable();
                mappings.peek().is_some()
                    && mappings.all(|(_, vstart, vend)| {
                        self.anchors.iter().any(|&(a, b)| b > vstart && a < vend)
                    })
                    && overlapping(maps, start, end)
                        .map(|(line, ..)| line)
                        .eq(overlapping(kept, start, end).map(|(line, ..)| line))
            }
            _ => false,
        };
        if !(current && self.live_as_kept(start, end, thp, live)) {
            self.smaps = read();
        }
        self.smaps.as_deref()
    }

    /// Whether `live` shows each mapping of the kept copy that overlaps
    /// `start..end`, up to the first the copy shows not in base pages, as
    /// the copy does. [`base_pages_in`] stops at that mapping, and what is
    /// checked is everything else it reads of a mapping that `maps` does not
    /// show: the inode and `ht` are in the line. A mapping the copy shows
    /// with no huge page is scanned only where it overlaps `start..end`.
    fn live_as_kept(&self, start: usize, end: usize, thp: bool, live: &impl Live) -> bool {
        let Some(kept) = &self.smaps else {
            return false;
        };
        if !thp {
            // Without transparent huge pages there is no advice to change and
            // no huge page to fault in; hugetlb is in the line.
            return true;
        }
        for m in mappings(kept) {
            if m.end <= start || m.start >= end {
                continue;
            }
            if m.inode != 0 || m.hugetlb {
                return true;
            }
            if live.no_huge(m.start, m.end) != Some(m.no_huge) {
                return false;
            }
            if !m.no_huge {
                return true;
            }
            if m.pmd_mapped {
                // Still not in base pages only while a huge page is left.
                return live.pmd_mapped(m.start, m.end) == Some(true);
            }
            if live.pmd_mapped(m.start.max(start), m.end.min(end)) != Some(false) {
                return false;
            }
        }
        true
    }

    /// Record that `start..start + len` is registered, so the mappings that
    /// hold it can be decided from the kept copy.
    pub(crate) fn anchor(&mut self, start: usize, len: usize) {
        self.anchors.push((start, start.saturating_add(len)));
    }

    /// Drop the copy and the anchors: a region was unregistered, so the
    /// memory of any anchor may since have been unmapped.
    pub(crate) fn clear(&mut self) {
        self.smaps = None;
        self.anchors.clear();
    }
}

/// [`Live`] from the running kernel, on Linux.
///
/// - `pmd_mapped` is a `PAGEMAP_SCAN` ioctl (Linux 6.7) on
///   `/proc/self/pagemap` for `PAGE_IS_HUGE`, which walks the page tables of
///   the range only: 7.2 ms for an 8 GiB mapping in base pages, where a read
///   of smaps took 80 ms, and 0.85–1.07 ms per GiB, both on a Linux 7.2.12
///   development host. A huge page that only part of the range
///   overlaps is reported. It also reports the huge zero page, which
///   `AnonHugePages` does not count: for a mapping the copy shows in base
///   pages that causes a read that was not needed, and for one the copy
///   shows with huge pages it keeps the copy's "not in base pages" when a
///   new read would show the mapping in base pages.
/// - `no_huge` is `madvise(MADV_COLLAPSE)` over one page at the start of a
///   PMD-aligned block inside the mapping. The kernel clamps the range to
///   whole huge pages, which leaves none, so nothing is collapsed; on Linux
///   7.2.12 it failed with `EINVAL` on a mapping advised `MADV_NOHUGEPAGE`
///   and succeeded on one not (with or without `MADV_HUGEPAGE`, and also
///   when mlocked, `MADV_MERGEABLE`, `MADV_DONTFORK`, `MADV_WIPEONFORK`,
///   `MADV_DONTDUMP`, holding guard pages, or registered with userfaultfd),
///   and collapsed nothing while a collapse of a whole block in the same
///   mapping succeeded. It also fails with `EINVAL` for every mapping after
///   `PR_SET_THP_DISABLE`, on a mapping no page of which has been touched,
///   and on a mapping that holds no aligned block. So a `Kernel` first tries
///   it on a scratch mapping, with and without the advice, once (on its
///   first `no_huge`), and gives `None` unless the two differ that way; a
///   mapping with no aligned block gives `None`. A mapping the cache asks
///   about holds an anchor, and registering the anchor's region faulted its
///   pages in; a mapping put in its place without being touched is what the
///   anchors exist to rule out. Each registration makes its own `Kernel`.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct Kernel {
    /// Whether the probe tells the advice apart, once tried.
    calibrated: std::cell::OnceCell<bool>,
}

#[cfg(target_os = "linux")]
impl Kernel {
    /// `MADV_COLLAPSE`, which the libc crate defines for glibc only.
    const MADV_COLLAPSE: libc::c_int = 25;

    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn pmd_size() -> Option<usize> {
        static PMD: OnceLock<Option<usize>> = OnceLock::new();
        *PMD.get_or_init(|| {
            std::fs::read_to_string(Path::new(THP).join("hpage_pmd_size"))
                .ok()?
                .trim()
                .parse()
                .ok()
                .filter(|&n: &usize| n.is_power_of_two())
        })
    }

    fn page_size() -> usize {
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(page).unwrap_or(4096)
    }

    /// `MADV_COLLAPSE` over the page at `at`: `Some(true)` for `EINVAL`,
    /// `Some(false)` for success, `None` for any other error.
    fn refused(at: usize) -> Option<bool> {
        // SAFETY: the range clamps to no whole huge page, so nothing in it
        // is changed; an address outside any mapping fails with ENOMEM.
        let rc = unsafe {
            libc::madvise(
                at as *mut libc::c_void,
                Self::page_size(),
                Self::MADV_COLLAPSE,
            )
        };
        if rc == 0 {
            return Some(false);
        }
        (std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL)).then_some(true)
    }

    /// Whether `refused` tells a mapping with `MADV_NOHUGEPAGE` from one
    /// without, tried on a scratch mapping: one page touched below a block
    /// of `pmd` bytes (touching inside it could fault a huge page in), the
    /// block probed, then advised and probed again.
    fn probe_works(pmd: usize) -> bool {
        let page = Self::page_size();
        if pmd <= page {
            return false;
        }
        // SAFETY: a new private anonymous reservation, checked, part of it
        // mapped over with MAP_FIXED, and all of it unmapped below.
        unsafe {
            let reserved = libc::mmap(
                std::ptr::null_mut(),
                3 * pmd,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if reserved == libc::MAP_FAILED {
                return false;
            }
            let block = (reserved as usize + page).next_multiple_of(pmd);
            let at = (block - page) as *mut libc::c_void;
            let mapped = libc::mmap(
                at,
                pmd + page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            );
            let works = mapped == at && {
                at.cast::<u8>().write_volatile(1);
                Self::refused(block) == Some(false)
                    && libc::madvise(at, pmd + page, libc::MADV_NOHUGEPAGE) == 0
                    && Self::refused(block) == Some(true)
            };
            libc::munmap(reserved, 3 * pmd);
            works
        }
    }
}

#[cfg(target_os = "linux")]
impl Live for Kernel {
    fn pmd_mapped(&self, start: usize, end: usize) -> Option<bool> {
        /// `struct pm_scan_arg` (`linux/fs.h`).
        #[repr(C)]
        #[derive(Default)]
        struct ScanArg {
            size: u64,
            flags: u64,
            start: u64,
            end: u64,
            walk_end: u64,
            vec: u64,
            vec_len: u64,
            max_pages: u64,
            category_inverted: u64,
            category_mask: u64,
            category_anyof_mask: u64,
            return_mask: u64,
        }
        /// `_IOWR('f', 16, struct pm_scan_arg)`.
        const PAGEMAP_SCAN: u64 = 0xc060_6610;
        const PAGE_IS_HUGE: u64 = 1 << 6;
        let file = std::fs::File::open("/proc/self/pagemap").ok()?;
        let mut region = [0u64; 3];
        let mut arg = ScanArg {
            size: size_of::<ScanArg>() as u64,
            start: start as u64,
            end: end as u64,
            vec: region.as_mut_ptr() as u64,
            vec_len: 1,
            max_pages: 1,
            category_mask: PAGE_IS_HUGE,
            return_mask: PAGE_IS_HUGE,
            ..ScanArg::default()
        };
        loop {
            // SAFETY: `arg` and the one `page_region` it names outlive the
            // call, which writes only those.
            let n = unsafe {
                libc::ioctl(
                    std::os::fd::AsRawFd::as_raw_fd(&file),
                    PAGEMAP_SCAN as _,
                    &mut arg,
                )
            };
            if n < 0 {
                return None;
            }
            if n > 0 {
                return Some(true);
            }
            if arg.walk_end >= arg.end || arg.walk_end <= arg.start {
                return (arg.walk_end >= arg.end).then_some(false);
            }
            arg.start = arg.walk_end;
        }
    }

    fn no_huge(&self, start: usize, end: usize) -> Option<bool> {
        let pmd = Self::pmd_size()?;
        let block = start.checked_next_multiple_of(pmd)?;
        if block.checked_add(pmd)? > end || !*self.calibrated.get_or_init(|| Self::probe_works(pmd))
        {
            return None;
        }
        Self::refused(block)
    }
}

/// The header line, trailing blanks trimmed, and the addresses of each
/// mapping in `text` (smaps or maps) that overlaps `start..end`.
fn overlapping(text: &str, start: usize, end: usize) -> impl Iterator<Item = (&str, usize, usize)> {
    text.lines().filter_map(move |line| {
        let (vstart, vend, _) = parse_header(line)?;
        (vend > start && vstart < end).then(|| (line.trim_end(), vstart, vend))
    })
}

/// `start-end perms offset dev inode [path]`, as hexadecimal addresses and a
/// decimal inode.
fn parse_header(line: &str) -> Option<(usize, usize, u64)> {
    let mut parts = line.split_ascii_whitespace();
    let (start, end) = parts.next()?.split_once('-')?;
    let start = usize::from_str_radix(start, 16).ok()?;
    let end = usize::from_str_radix(end, 16).ok()?;
    let perms = parts.next()?;
    if perms.len() != 4 {
        return None;
    }
    let _offset = parts.next()?;
    let _dev = parts.next()?;
    let inode = parts.next()?.parse().ok()?;
    Some((start, end, inode))
}

/// Whether the kernel has transparent huge pages. False on Hermit, which
/// has none, and whose libc module has no `mmap` to test with.
#[cfg(target_os = "hermit")]
pub(crate) fn thp_configured() -> bool {
    false
}

/// Whether the kernel has transparent huge pages: `MADV_NOHUGEPAGE` on a
/// scratch mapping does not fail with `EINVAL`, which it does on a kernel
/// built without them. Decided once per process. Asks the kernel, not
/// sysfs, which a container may not mount.
#[cfg(not(target_os = "hermit"))]
pub(crate) fn thp_configured() -> bool {
    static THP_CONFIGURED: OnceLock<bool> = OnceLock::new();
    *THP_CONFIGURED.get_or_init(|| {
        // SAFETY: a new private anonymous mapping of one page, checked, and
        // unmapped below.
        unsafe {
            let ptr = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if ptr == libc::MAP_FAILED {
                return true;
            }
            #[cfg(target_os = "linux")]
            let refused = libc::madvise(ptr, 4096, libc::MADV_NOHUGEPAGE) != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
            #[cfg(not(target_os = "linux"))]
            let refused = true;
            libc::munmap(ptr, 4096);
            !refused
        }
    })
}

/// Whether the kernel faults multi-page folios smaller than a PMD (mTHP)
/// into anonymous memory not advised `MADV_HUGEPAGE`: a
/// `hugepages-<size>kB/enabled` below `hpage_pmd_size` set to `always`, or to
/// `inherit` with the top-level `enabled` set to `always`.
pub(crate) fn small_folios_always() -> bool {
    let read = |path: &str| std::fs::read_to_string(Path::new(THP).join(path)).ok();
    let Some(pmd) = read("hpage_pmd_size").and_then(|s| s.trim().parse::<u64>().ok()) else {
        return false;
    };
    let top = read("enabled");
    let Ok(dir) = std::fs::read_dir(THP) else {
        return false;
    };
    dir.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(kib) = name.to_str().and_then(|n| {
            n.strip_prefix("hugepages-")?
                .strip_suffix("kB")?
                .parse::<u64>()
                .ok()
        }) else {
            return false;
        };
        let enabled = read(&format!("{}/enabled", name.to_string_lossy()));
        kib * 1024 < pmd && faults_always(enabled.as_deref(), top.as_deref())
    })
}

/// Whether a size whose `enabled` file reads `size` is faulted in without
/// `MADV_HUGEPAGE`, given the top-level `enabled` file `top`. Each file names
/// its setting in brackets, as in `always [madvise] never`.
fn faults_always(size: Option<&str>, top: Option<&str>) -> bool {
    let selected = |text: Option<&str>| {
        let text = text?;
        let start = text.find('[')? + 1;
        let end = start + text[start..].find(']')?;
        Some(text[start..end].to_string())
    };
    match selected(size).as_deref() {
        Some("always") => true,
        Some("inherit") => selected(top).as_deref() == Some("always"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vma(start: usize, end: usize, inode: u64, huge_kib: usize, flags: &str) -> String {
        format!(
            "{start:x}-{end:x} rw-p 00000000 00:00 {inode} \n\
             Size:               {} kB\n\
             AnonHugePages:      {huge_kib} kB\n\
             ShmemPmdMapped:        0 kB\n\
             FilePmdMapped:         0 kB\n\
             VmFlags: rd wr mr mw me ac {flags}\n",
            (end - start) / 1024
        )
    }

    const A: usize = 0x7f00_0000_0000;
    const M: usize = 1 << 20;

    /// `anon_huge_kib_in` sums the mappings that overlap the range only.
    #[test]
    fn anon_huge_pages_are_summed_over_the_overlapping_mappings() {
        let smaps = vma(A, A + 4 * M, 0, 2048, "hg")
            + &vma(A + 4 * M, A + 8 * M, 0, 4096, "hg")
            + &vma(A + 8 * M, A + 10 * M, 0, 2048, "hg");
        assert_eq!(anon_huge_kib_in(&smaps, A, 8 * M), 6144);
        assert_eq!(anon_huge_kib_in(&smaps, A + 4 * M, 4 * M), 4096);
        assert_eq!(anon_huge_kib_in(&smaps, A + 10 * M, M), 0);
    }

    #[test]
    fn an_advised_anonymous_mapping_is_base_pages() {
        let smaps = vma(A, A + 4 * M, 0, 0, "nh");
        assert!(base_pages_in(&smaps, A + M, 2 * M, true));
        assert!(base_pages_in(&smaps, A, 4 * M, true));
    }

    #[test]
    fn adjacent_mappings_cover_a_range_together() {
        let smaps = vma(A, A + 2 * M, 0, 0, "nh") + &vma(A + 2 * M, A + 4 * M, 0, 0, "nh");
        assert!(base_pages_in(&smaps, A + M, 2 * M, true));
    }

    #[test]
    fn anything_else_is_not() {
        let advised = vma(A, A + 4 * M, 0, 0, "nh");
        assert!(
            !base_pages_in(&vma(A, A + 4 * M, 0, 0, "hg"), A, M, true),
            "no nh"
        );
        assert!(
            !base_pages_in(&vma(A, A + 4 * M, 0, 2048, "nh"), A, M, true),
            "a huge page"
        );
        assert!(
            !base_pages_in(&vma(A, A + 4 * M, 0, 0, "nh ht"), A, M, true),
            "hugetlb"
        );
        assert!(
            !base_pages_in(&vma(A, A + 4 * M, 42, 0, "nh"), A, M, true),
            "a file or shmem"
        );
        assert!(
            !base_pages_in(&advised, A + 3 * M, 2 * M, true),
            "runs past the mapping"
        );
        assert!(!base_pages_in(&advised, A, 0, true), "empty");
        let gap = vma(A, A + M, 0, 0, "nh") + &vma(A + 2 * M, A + 4 * M, 0, 0, "nh");
        assert!(!base_pages_in(&gap, A, 3 * M, true), "a gap");
        let one_unadvised = vma(A, A + 2 * M, 0, 0, "nh") + &vma(A + 2 * M, A + 4 * M, 0, 0, "");
        assert!(
            !base_pages_in(&one_unadvised, A, 4 * M, true),
            "one mapping unadvised"
        );
    }

    /// Without transparent huge pages `nh` is not required; hugetlb, files
    /// and huge pages still are not base pages.
    #[test]
    fn without_thp_nh_is_not_required() {
        assert!(base_pages_in(&vma(A, A + 4 * M, 0, 0, ""), A, M, false));
        assert!(!base_pages_in(&vma(A, A + 4 * M, 0, 0, "ht"), A, M, false));
        assert!(!base_pages_in(&vma(A, A + 4 * M, 42, 0, ""), A, M, false));
    }

    #[test]
    fn small_folios_fault_on_always_or_inherited_always() {
        let always = Some("[always] inherit madvise never");
        let inherit = Some("always [inherit] madvise never");
        let madvise = Some("always inherit [madvise] never");
        assert!(faults_always(always, None));
        assert!(faults_always(inherit, Some("[always] madvise never")));
        assert!(!faults_always(inherit, Some("always [madvise] never")));
        assert!(!faults_always(madvise, Some("[always] madvise never")));
        assert!(!faults_always(None, Some("[always] madvise never")));
    }

    /// Lines from a real smaps, a named anonymous mapping and a file mapping
    /// with a path that contains spaces.
    #[test]
    fn real_header_forms_parse() {
        let smaps = format!(
            "{A:x}-{:x} rw-p 00000000 00:00 0                          [anon:arena]\n\
             AnonHugePages:         0 kB\n\
             VmFlags: rd wr mr mw me ac sd nh\n\
             {:x}-{:x} r--p 00000000 103:02 1234                     /tmp/a b c\n\
             AnonHugePages:         0 kB\n\
             VmFlags: rd mr mw me sd nh\n",
            A + M,
            A + M,
            A + 2 * M
        );
        assert!(base_pages_in(&smaps, A, M, true));
        assert!(!base_pages_in(&smaps, A, 2 * M, true));
    }

    /// The maps lines of the mappings in `smaps`, as `/proc/self/maps` has
    /// them: each header, padded as the kernel pads it.
    fn maps_of(smaps: &str) -> String {
        smaps
            .lines()
            .filter(|l| parse_header(l).is_some())
            .map(|l| format!("{l}   \n"))
            .collect()
    }

    /// A [`Live`] that answers from `now`, the smaps text a read would give,
    /// and counts its calls. A scan finds a huge page where `huge` says
    /// when it is set, and otherwise anywhere in a mapping `now` shows with
    /// one.
    struct Fake {
        now: std::cell::RefCell<String>,
        huge: std::cell::RefCell<Option<Vec<(usize, usize)>>>,
        scanned: std::cell::RefCell<Vec<(usize, usize)>>,
        scan_works: std::cell::Cell<bool>,
        probe_works: std::cell::Cell<bool>,
        scans: std::cell::Cell<u32>,
        probes: std::cell::Cell<u32>,
    }

    impl Fake {
        fn new(now: &str) -> Self {
            Fake {
                now: std::cell::RefCell::new(now.to_string()),
                huge: std::cell::RefCell::new(None),
                scanned: std::cell::RefCell::new(Vec::new()),
                scan_works: std::cell::Cell::new(true),
                probe_works: std::cell::Cell::new(true),
                scans: std::cell::Cell::new(0),
                probes: std::cell::Cell::new(0),
            }
        }

        fn set(&self, now: &str) {
            *self.now.borrow_mut() = now.to_string();
        }

        fn maps(&self) -> String {
            maps_of(&self.now.borrow())
        }
    }

    impl Live for Fake {
        fn pmd_mapped(&self, start: usize, end: usize) -> Option<bool> {
            self.scans.set(self.scans.get() + 1);
            self.scanned.borrow_mut().push((start, end));
            self.scan_works.get().then(|| match &*self.huge.borrow() {
                Some(huge) => huge.iter().any(|&(a, b)| b > start && a < end),
                None => mappings(&self.now.borrow())
                    .any(|m| m.end > start && m.start < end && m.pmd_mapped),
            })
        }
        fn no_huge(&self, start: usize, _end: usize) -> Option<bool> {
            self.probes.set(self.probes.get() + 1);
            if !self.probe_works.get() {
                return None;
            }
            mappings(&self.now.borrow())
                .find(|m| m.start <= start && start < m.end)
                .map(|m| m.no_huge)
        }
    }

    /// Whether `start..start + len` is in base pages by the text
    /// `smaps_for` gives, and whether it read smaps for it. A read gives
    /// `live`'s text.
    fn decide_len(cache: &mut Cache, live: &Fake, start: usize, len: usize) -> (bool, bool) {
        let mut did_read = false;
        let maps = live.maps();
        let smaps = cache.smaps_for(Some(&maps), start, len, true, live, || {
            did_read = true;
            Some(live.now.borrow().clone())
        });
        (
            smaps.is_some_and(|s| base_pages_in(s, start, len, true)),
            did_read,
        )
    }

    fn decide(cache: &mut Cache, live: &Fake, start: usize) -> (bool, bool) {
        decide_len(cache, live, start, M)
    }

    /// The kept copy answers for a mapping that holds an anchor while maps
    /// shows it unchanged, and a read replaces it otherwise.
    #[test]
    fn cache_reuses_an_anchored_unchanged_mapping() {
        let smaps = vma(A, A + 4 * M, 0, 0, "nh") + &vma(A + 8 * M, A + 10 * M, 0, 0, "nh");
        let live = Fake::new(&smaps);
        let mut cache = Cache::default();
        // No copy yet: read.
        assert_eq!(decide(&mut cache, &live, A), (true, true));
        // No anchor yet: read again.
        assert_eq!(decide(&mut cache, &live, A + M), (true, true));
        cache.anchor(A, M);
        // Anchored and unchanged: kept.
        assert_eq!(decide(&mut cache, &live, A + M), (true, false));
        assert_eq!(decide(&mut cache, &live, A + 3 * M), (true, false));
        // Another mapping changed: still kept.
        live.set(&(vma(A, A + 4 * M, 0, 0, "nh") + &vma(A + 12 * M, A + 14 * M, 0, 0, "")));
        assert_eq!(decide(&mut cache, &live, A + 2 * M), (true, false));
        live.set(&smaps);
        // A mapping with no anchor: read.
        assert_eq!(decide(&mut cache, &live, A + 8 * M), (true, true));
        // Maps unreadable: read.
        let mut did_read = false;
        cache.smaps_for(None, A + M, M, true, &live, || {
            did_read = true;
            Some(smaps.clone())
        });
        assert!(did_read);
        // The anchored mapping split: read, and the read decides.
        let split = vma(A, A + 2 * M, 0, 0, "nh") + &vma(A + 2 * M, A + 4 * M, 0, 0, "hg");
        live.set(&split);
        assert_eq!(decide(&mut cache, &live, A + 2 * M), (false, true));
        // The new mapping holds no anchor until a range in it is registered.
        cache.anchor(A + 2 * M, M);
        assert_eq!(decide(&mut cache, &live, A + 2 * M), (false, false));
        // A range the copy shows unmapped: read.
        assert_eq!(decide(&mut cache, &live, A + 5 * M), (false, true));
        // After `clear`, nothing is kept.
        cache.clear();
        live.set(&smaps);
        assert_eq!(decide(&mut cache, &live, A), (true, true));
        assert_eq!(decide(&mut cache, &live, A), (true, true));
    }

    /// A range across two mappings is kept only when both hold an anchor.
    #[test]
    fn cache_needs_an_anchor_in_each_mapping() {
        let live =
            Fake::new(&(vma(A, A + 2 * M, 0, 0, "nh") + &vma(A + 2 * M, A + 4 * M, 0, 0, "nh")));
        let mut cache = Cache::default();
        assert_eq!(decide_len(&mut cache, &live, A + M, 2 * M), (true, true));
        cache.anchor(A, M);
        assert_eq!(
            decide_len(&mut cache, &live, A + M, 2 * M),
            (true, true),
            "the second mapping holds no anchor"
        );
        cache.anchor(A + 3 * M, M);
        assert_eq!(decide_len(&mut cache, &live, A + M, 2 * M), (true, false));
    }

    /// A failed read keeps nothing.
    #[test]
    fn cache_failed_read() {
        let live = Fake::new(&vma(A, A + 4 * M, 0, 0, "nh"));
        let maps = live.maps();
        let mut cache = Cache::default();
        assert!(
            cache
                .smaps_for(Some(&maps), A, M, true, &live, || None)
                .is_none()
        );
        cache.anchor(A, M);
        assert!(
            cache
                .smaps_for(Some(&maps), A, M, true, &live, || None)
                .is_none()
        );
    }

    /// A copy and anchor for `A..A + 4 * M`, advised `flags`, kept.
    fn kept(flags: &str, huge_kib: usize) -> (Cache, Fake) {
        let live = Fake::new(&vma(A, A + 4 * M, 0, huge_kib, flags));
        let mut cache = Cache::default();
        decide(&mut cache, &live, A);
        cache.anchor(A, M);
        (cache, live)
    }

    /// `MADV_HUGEPAGE` over the whole mapping changes its `VmFlags` and not
    /// its line: the probe sees it, and the read decides.
    #[test]
    fn cache_sees_advice_changed_in_place() {
        let (mut cache, live) = kept("nh", 0);
        assert_eq!(decide(&mut cache, &live, A + M), (true, false));
        live.set(&vma(A, A + 4 * M, 0, 0, "hg"));
        assert_eq!(decide(&mut cache, &live, A + M), (false, true));
        // And back: the copy now shows the mapping without the advice, and
        // a mapping that gained it is read again.
        cache.anchor(A + M, M);
        assert_eq!(decide(&mut cache, &live, A + 2 * M), (false, false));
        live.set(&vma(A, A + 4 * M, 0, 0, "nh"));
        assert_eq!(decide(&mut cache, &live, A + 2 * M), (true, true));
    }

    /// Huge pages put into the range, with its advice put back after (or
    /// moved in by `mremap` or `UFFDIO_MOVE`), leave the same line and
    /// flags: a scan of the range finds them, and the read decides.
    #[test]
    fn cache_sees_huge_pages_put_in() {
        let (mut cache, live) = kept("nh", 0);
        live.set(&vma(A, A + 4 * M, 0, 2048, "nh"));
        assert_eq!(decide(&mut cache, &live, A + M), (false, true));
        assert_eq!(live.scans.get(), 1);
    }

    /// Every check of a mapping the copy shows in base pages scans, and
    /// scans only the part of the mapping in the range: a huge page put
    /// into the mapping outside the range is not seen, and one that only
    /// part of the range overlaps is.
    #[test]
    fn cache_scans_only_the_range() {
        let (mut cache, live) = kept("nh", 0);
        assert_eq!(decide(&mut cache, &live, A + M), (true, false));
        assert_eq!(decide(&mut cache, &live, A + M), (true, false));
        assert_eq!(live.scans.get(), 2, "each check scans");
        assert_eq!(*live.scanned.borrow(), [(A + M, A + 2 * M); 2]);
        live.scanned.borrow_mut().clear();
        // A range that runs past the mapping is scanned to its end.
        assert_eq!(
            decide_len(&mut cache, &live, A + 3 * M, 2 * M),
            (false, false)
        );
        assert_eq!(*live.scanned.borrow(), [(A + 3 * M, A + 4 * M)]);
        // A huge page at A + 2M..A + 4M, the mapping's line unchanged.
        cache.anchor(A, M);
        live.set(&vma(A, A + 4 * M, 0, 2048, "nh"));
        *live.huge.borrow_mut() = Some(vec![(A + 2 * M, A + 4 * M)]);
        assert_eq!(
            decide(&mut cache, &live, A + M),
            (true, false),
            "outside the range: decided from the copy"
        );
        assert_eq!(
            decide_len(&mut cache, &live, A + M, M + 4096),
            (false, true),
            "partly overlapped: read"
        );
        // A scan that cannot be made reads.
        live.set(&vma(A, A + 4 * M, 0, 0, "nh"));
        *live.huge.borrow_mut() = None;
        assert_eq!(
            decide(&mut cache, &live, A + M),
            (true, true),
            "the copy shows a huge page that has gone"
        );
        assert_eq!(decide(&mut cache, &live, A + M), (true, false));
        live.scan_works.set(false);
        assert_eq!(decide(&mut cache, &live, A + M), (true, true));
    }

    /// A probe that cannot be made reads.
    #[test]
    fn cache_reads_without_the_probe() {
        let (mut cache, live) = kept("nh", 0);
        live.probe_works.set(false);
        assert_eq!(decide(&mut cache, &live, A + M), (true, true));
    }

    /// A mapping the copy shows with a huge page is kept only while a scan
    /// still finds one.
    #[test]
    fn cache_keeps_huge_pages_only_while_they_last() {
        let (mut cache, live) = kept("nh", 2048);
        assert_eq!(decide(&mut cache, &live, A + M), (false, false));
        live.set(&vma(A, A + 4 * M, 0, 0, "nh"));
        assert_eq!(decide(&mut cache, &live, A + M), (true, true));
    }

    /// A mapping the copy shows unadvised is kept without a scan while the
    /// probe shows it still unadvised.
    #[test]
    fn cache_keeps_an_unadvised_mapping() {
        let (mut cache, live) = kept("", 0);
        assert_eq!(decide(&mut cache, &live, A + M), (false, false));
        assert_eq!(live.scans.get(), 0);
    }

    /// The checks stop at the first mapping the copy shows not in base
    /// pages, where `base_pages_in` stops.
    #[test]
    fn cache_checks_mappings_in_order() {
        let live =
            Fake::new(&(vma(A, A + 2 * M, 0, 0, "") + &vma(A + 2 * M, A + 4 * M, 0, 0, "nh")));
        let mut cache = Cache::default();
        decide_len(&mut cache, &live, A, 4 * M);
        cache.anchor(A, M);
        cache.anchor(A + 2 * M, M);
        assert_eq!(decide_len(&mut cache, &live, A, 4 * M), (false, false));
        assert_eq!(live.probes.get(), 1, "the second mapping is not probed");
        // A mapping changed after the first one that is not in base pages
        // does not change the answer, and is not looked at.
        live.set(&(vma(A, A + 2 * M, 0, 0, "") + &vma(A + 2 * M, A + 4 * M, 0, 0, "hg")));
        assert_eq!(decide_len(&mut cache, &live, A, 4 * M), (false, false));
    }

    /// Without transparent huge pages nothing is probed or scanned.
    #[test]
    fn cache_without_thp_asks_nothing() {
        let live = Fake::new(&vma(A, A + 4 * M, 0, 0, ""));
        let maps = live.maps();
        let mut cache = Cache::default();
        cache.smaps_for(Some(&maps), A, M, false, &live, || {
            Some(live.now.borrow().clone())
        });
        cache.anchor(A, M);
        let mut did_read = false;
        cache.smaps_for(Some(&maps), A + M, M, false, &live, || {
            did_read = true;
            None
        });
        assert!(!did_read);
        assert_eq!((live.probes.get(), live.scans.get()), (0, 0));
    }

    /// A private anonymous mapping of `len` bytes, advised `advice` (if any)
    /// and touched, between two `PROT_NONE` reservations of `len` bytes that
    /// keep it from merging with a mapping another test makes. A `len` of
    /// at least twice the PMD size holds a whole PMD-aligned block.
    /// [`unmap`] unmaps it and the reservations.
    #[cfg(target_os = "linux")]
    fn scratch(len: usize, advice: Option<libc::c_int>) -> *mut libc::c_void {
        // SAFETY: a new private anonymous reservation, checked, whose middle
        // third is mapped over with MAP_FIXED; `unmap` unmaps it all.
        unsafe {
            let reserved = libc::mmap(
                std::ptr::null_mut(),
                3 * len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(reserved, libc::MAP_FAILED);
            let at = reserved.cast::<u8>().add(len).cast::<libc::c_void>();
            let ptr = libc::mmap(
                at,
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            );
            assert_eq!(ptr, at);
            if let Some(advice) = advice {
                assert_eq!(libc::madvise(ptr, len, advice), 0);
            }
            std::ptr::write_bytes(ptr.cast::<u8>(), 1, len);
            ptr
        }
    }

    /// Unmap what [`scratch`] mapped at `ptr`.
    #[cfg(target_os = "linux")]
    fn unmap(ptr: *mut libc::c_void, len: usize) {
        // SAFETY: the reservation `scratch` made around `ptr`.
        unsafe { libc::munmap(ptr.cast::<u8>().sub(len).cast(), 3 * len) };
    }

    /// Whether the running kernel is at least `major.minor`.
    #[cfg(target_os = "linux")]
    fn kernel_at_least(major: u32, minor: u32) -> bool {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .and_then(|r| crate::memlock::KernelVersion::parse(r.trim()))
            .is_some_and(|k| k >= crate::memlock::KernelVersion { major, minor })
    }

    /// Whether the probe must work here: transparent huge pages, a kernel
    /// with `MADV_COLLAPSE` (6.1), and no `PR_SET_THP_DISABLE` on this
    /// process.
    #[cfg(target_os = "linux")]
    fn probe_expected() -> bool {
        // SAFETY: PR_GET_THP_DISABLE takes no pointer.
        let disabled = unsafe { libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) };
        thp_configured() && Kernel::pmd_size().is_some() && kernel_at_least(6, 1) && disabled == 0
    }

    /// Whether the mapping holding `at` shows a PMD-mapped huge page in this
    /// process's smaps.
    #[cfg(target_os = "linux")]
    fn smaps_shows_huge(at: usize) -> bool {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        mappings(&smaps).any(|m| m.start <= at && at < m.end && m.pmd_mapped)
    }

    /// The running kernel's answers, on Linux with transparent huge pages:
    /// the probe tells an advised mapping from one that is not; a scan
    /// finds no huge page in a mapping in base pages, and finds one faulted
    /// in, from a range that overlaps only part of it. (That a successful
    /// probe collapses nothing is measured in the [`Kernel`] docs and is
    /// not asserted here: once advice allows huge pages, khugepaged can
    /// collapse the mapping at any time, so the check would race.)
    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_answers() {
        if !thp_configured() || Kernel::pmd_size().is_none() {
            eprintln!("no transparent huge pages; not checked");
            return;
        }
        let pmd = Kernel::pmd_size().unwrap();
        let page = Kernel::page_size();
        let len = 4 * pmd;
        let advised = scratch(len, Some(libc::MADV_NOHUGEPAGE));
        let (start, end) = (advised as usize, advised as usize + len);
        // PAGEMAP_SCAN is Linux 6.7.
        let scans = kernel_at_least(6, 7);
        let expect = |huge: bool| scans.then_some(huge);
        // Faulted in while advised, so in base pages. Scanned before the
        // advice changes below: once MADV_HUGEPAGE allows it, khugepaged may
        // collapse the region at any time (RINGLINE-152).
        assert_eq!(Kernel::new().pmd_mapped(start, end), expect(false));
        assert_eq!(
            Kernel::probe_works(pmd),
            probe_expected(),
            "the probe works wherever MADV_COLLAPSE does"
        );
        if probe_expected() {
            assert_eq!(Kernel::new().no_huge(start, end), Some(true));
            // SAFETY: the mapping above.
            assert_eq!(
                unsafe { libc::madvise(advised, len, libc::MADV_HUGEPAGE) },
                0
            );
            assert_eq!(Kernel::new().no_huge(start, end), Some(false));
            assert_eq!(
                Kernel::new().no_huge(start, start + pmd / 2),
                None,
                "no aligned block"
            );
        } else {
            eprintln!("MADV_COLLAPSE cannot be used here; probe not checked");
        }
        unmap(advised, len);

        let hinted = scratch(len, Some(libc::MADV_HUGEPAGE));
        let block = (hinted as usize).next_multiple_of(pmd);
        if smaps_shows_huge(block) {
            let k = Kernel::new();
            assert_eq!(
                k.pmd_mapped(hinted as usize, hinted as usize + len),
                expect(true)
            );
            assert_eq!(
                k.pmd_mapped(block + pmd - page, block + pmd + page),
                expect(true),
                "a range that overlaps the end of one huge page"
            );
        } else {
            eprintln!("no huge page could be faulted in; scan of one not checked");
        }
        unmap(hinted, len);
    }

    /// On Linux, the headers in this process's smaps are its maps lines, so
    /// an anchored mapping is decided from the copy while nothing has
    /// changed, and is read again once it is split, or once
    /// `MADV_HUGEPAGE` over the whole of it changes its flags in place.
    #[cfg(target_os = "linux")]
    #[test]
    fn cache_this_process() {
        // At least one whole aligned block, whatever the huge page size, so
        // the probe can run and the copy can be kept.
        let len = 2 * Kernel::pmd_size().unwrap_or(2 << 20);
        let ptr = scratch(len, Some(libc::MADV_NOHUGEPAGE));
        let start = ptr as usize;
        let maps = || std::fs::read_to_string("/proc/self/maps").ok();
        let smaps = || std::fs::read_to_string("/proc/self/smaps").ok();
        let thp = thp_configured();
        let mut cache = Cache::default();
        let decide = |cache: &mut Cache| {
            let mut read = false;
            let text = cache.smaps_for(maps().as_deref(), start, len, thp, &Kernel::new(), || {
                read = true;
                smaps()
            });
            (
                text.is_some_and(|s| base_pages_in(s, start, len, thp)),
                read,
            )
        };
        assert!(decide(&mut cache).1);
        cache.anchor(start, len);
        // Kept when the probe and the scan both work, and always without
        // transparent huge pages.
        let kept = !thp || (probe_expected() && kernel_at_least(6, 7));
        assert_eq!(decide(&mut cache), (thp, !kept), "kept while unchanged");
        if thp {
            // SAFETY: the mapping above.
            unsafe { libc::madvise(ptr, len, libc::MADV_HUGEPAGE) };
            assert_eq!(decide(&mut cache), (false, true), "advice changed in place");
        }
        // Advising half of it splits the mapping, which maps shows.
        // SAFETY: inside the mapping above.
        unsafe { libc::madvise(ptr, len / 2, libc::MADV_NOHUGEPAGE) };
        assert!(decide(&mut cache).1, "a split mapping is read again");
        unmap(ptr, len);
    }

    /// The test binary's own memory, on Linux: an advised mapping is base
    /// pages, and the same mapping without the advice is not.
    #[cfg(target_os = "linux")]
    #[test]
    fn this_process() {
        let len = 4 << 20;
        // SAFETY: a new private anonymous mapping, checked, and unmapped below.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        let read = || std::fs::read_to_string("/proc/self/smaps").unwrap();
        assert!(!base_pages_in(&read(), ptr as usize, len, true));
        // SAFETY: the mapping above.
        unsafe {
            libc::madvise(ptr, len, libc::MADV_NOHUGEPAGE);
            std::ptr::write_bytes(ptr.cast::<u8>(), 1, len);
        }
        assert!(base_pages_in(&read(), ptr as usize, len, true));
        // SAFETY: the mapping above.
        unsafe { libc::munmap(ptr, len) };
    }
}
