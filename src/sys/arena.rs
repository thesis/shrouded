//! Pages shared by small values.
//!
//! The system locks memory in whole pages, so a page per value spends the
//! lock limit on empty space. Here many values share a page:
//!
//! ```text
//! +-------+--------+--------+--------+- - -+---------+-------+
//! | guard | page 0 | page 1 | page 2 |     | page 15 | guard |
//! +-------+--------+--------+--------+- - -+---------+-------+
//!           in use   in use   reserved until needed
//! ```
//!
//! Each page is divided into granules, and a value takes a run of them. All
//! bookkeeping is on the normal heap, out of reach of an overflowing value.
//!
//! Locks do not nest, so only the arena locks and unlocks its pages, never a
//! value. For the same reason a value here cannot be made inaccessible on its
//! own.

use super::{platform, Locking};
use crate::error::{Result, ShroudError};
use crate::policy::Policy;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Pages in a chunk. Small, because a process that has called
/// `mlockall(MCL_FUTURE)` pays for a whole chunk as soon as it is reserved.
const CHUNK_PAGES: usize = 16;

/// The unit of allocation in bytes, and the least alignment of a value.
const GRANULE: usize = 16;

static ARENA: Mutex<Arena> = Mutex::new(Arena {
    is_fork_handled: false,
    owner: None,
    chunks: BTreeMap::new(),
});

fn arena() -> MutexGuard<'static, Arena> {
    ARENA.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    /// The arena's lock while this thread forks.
    static HELD_FOR_FORK: Cell<Option<MutexGuard<'static, Arena>>> = const { Cell::new(None) };
}

/// Takes the lock before a fork. Otherwise another thread could hold it, and
/// in the child nothing would ever release it.
extern "C" fn before_fork() {
    let guard = arena();
    // Fails only while the thread ends. The fork then goes without the lock.
    let _ = HELD_FOR_FORK.try_with(|held| held.set(Some(guard)));
}

extern "C" fn after_fork_in_parent() {
    let _ = HELD_FOR_FORK.try_with(Cell::take);
}

extern "C" fn after_fork_in_child() {
    if let Ok(Some(mut arena)) = HELD_FOR_FORK.try_with(Cell::take) {
        arena.owner = None;
    }
}

/// Gives up the empty page kept for the next value. Returns whether there was
/// one.
pub fn release_spare() -> bool {
    arena().release_spare()
}

/// Whether a value should share a page. A larger one would leave little room
/// for others.
pub fn fits(size: usize, alignment: usize) -> bool {
    let page = platform::page_size();
    size > 0 && size <= page / 2 && alignment <= page
}

/// Room for one value. Its owner must wipe it before dropping it.
pub struct Slot {
    ptr: *mut u8,
    size: usize,
}

impl Slot {
    /// Finds zeroed room for a value that [`fits`].
    pub fn new(size: usize, alignment: usize, policy: Policy) -> Result<Self> {
        let (ptr, locking) = arena().allocate(size, alignment, policy)?;
        // The arena is unlocked again by now.
        let slot = Self { ptr, size };
        locking.report();
        Ok(slot)
    }

    pub fn data(&self) -> *mut u8 {
        self.ptr
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        arena().free(self.ptr, self.size);
    }
}

struct Arena {
    is_fork_handled: bool,
    /// The process that locked the pages. Unknown in a new child.
    owner: Option<u32>,
    /// By the address of their first page.
    chunks: BTreeMap<usize, Chunk>,
}

#[derive(Clone, Copy)]
struct PageId {
    chunk: usize,
    index: usize,
}

impl Arena {
    fn allocate(
        &mut self,
        size: usize,
        alignment: usize,
        policy: Policy,
    ) -> Result<(*mut u8, Locking)> {
        if !self.is_fork_handled {
            self.is_fork_handled = true;
            platform::on_fork(before_fork, after_fork_in_parent, after_fork_in_child);
        }
        self.notice_fork();
        let run = Run {
            granules: size.div_ceil(GRANULE),
            step: alignment.div_ceil(GRANULE),
        };

        if let Some(ptr) = self.take_from(PageState::Locked, run, policy) {
            return Ok((ptr, Locking::Locked));
        }
        // Some of the lock limit may be free again.
        if let Some((id, start)) = self.find(PageState::Unlocked, run, policy) {
            if let Some(chunk) = self.chunks.get_mut(&id.chunk) {
                let locking = chunk.lock(id.index, policy)?;
                return Ok((chunk.take(id.index, start, run), locking));
            }
        }
        let (id, locking) = self.add_page(policy)?;
        self.chunks
            .get_mut(&id.chunk)
            .map(|chunk| (chunk.take(id.index, 0, run), locking))
            .ok_or_else(|| ShroudError::AllocationFailed("arena chunk missing".to_string()))
    }

    fn take_from(&mut self, state: PageState, run: Run, policy: Policy) -> Option<*mut u8> {
        let (id, start) = self.find(state, run, policy)?;
        let chunk = self.chunks.get_mut(&id.chunk)?;
        Some(chunk.take(id.index, start, run))
    }

    /// Finds the first page in `state` with room for `run`.
    fn find(&self, state: PageState, run: Run, policy: Policy) -> Option<(PageId, usize)> {
        self.usable_chunks(policy).find_map(|(&chunk, c)| {
            c.pages.iter().enumerate().find_map(|(index, page)| {
                if page.state != state {
                    return None;
                }
                Some((PageId { chunk, index }, page.find(run)?))
            })
        })
    }

    fn usable_chunks(&self, policy: Policy) -> impl Iterator<Item = (&usize, &Chunk)> {
        self.chunks
            .iter()
            .filter(move |(_, c)| !c.is_inherited && (c.is_excluded || !policy.is_strict()))
    }

    /// Commits another page, in a new chunk if every other is full.
    fn add_page(&mut self, policy: Policy) -> Result<(PageId, Locking)> {
        let reserved = self.usable_chunks(policy).find_map(|(&chunk, c)| {
            let index = c
                .pages
                .iter()
                .position(|p| p.state == PageState::Reserved)?;
            Some(PageId { chunk, index })
        });
        let id = match reserved {
            Some(id) => id,
            None => {
                let chunk = Chunk::new(policy)?;
                let key = chunk.data as usize;
                self.chunks.insert(key, chunk);
                PageId {
                    chunk: key,
                    index: 0,
                }
            }
        };
        let Some(chunk) = self.chunks.get_mut(&id.chunk) else {
            return Err(ShroudError::AllocationFailed(
                "arena chunk missing".to_string(),
            ));
        };
        let locking = chunk.commit(id.index, policy);
        if locking.is_err() {
            self.remove_if_unused(id.chunk);
        }
        Ok((id, locking?))
    }

    fn free(&mut self, ptr: *mut u8, size: usize) {
        self.notice_fork();
        let address = ptr as usize;
        let Some((&key, chunk)) = self.chunks.range_mut(..=address).next_back() else {
            return;
        };
        let offset = address - key;
        let index = offset / chunk.page_size;
        let start = offset % chunk.page_size / GRANULE;
        chunk.pages[index].set(start, size.div_ceil(GRANULE), false);
        if chunk.pages[index].used == 0 {
            self.page_emptied(key, index);
        }
    }

    /// Gives an empty page back, unless it is the only spare. Keeping one
    /// saves a round of system calls when values come and go.
    fn page_emptied(&mut self, key: usize, index: usize) {
        let spares = self
            .chunks
            .values()
            .filter(|c| !c.is_inherited)
            .flat_map(|c| &c.pages)
            .filter(|p| p.used == 0 && p.state == PageState::Locked)
            .count();
        let Some(chunk) = self.chunks.get_mut(&key) else {
            return;
        };
        let is_spare = !chunk.is_inherited && chunk.pages[index].state == PageState::Locked;
        if is_spare && spares == 1 {
            return;
        }
        chunk.decommit(index);
        self.remove_if_unused(key);
    }

    fn remove_if_unused(&mut self, key: usize) {
        let is_unused = |c: &Chunk| c.pages.iter().all(|p| p.state == PageState::Reserved);
        if self.chunks.get(&key).is_some_and(is_unused) {
            self.chunks.remove(&key);
        }
    }

    fn release_spare(&mut self) -> bool {
        self.notice_fork();
        let spare = self.chunks.iter().find_map(|(&key, chunk)| {
            let mut pages = chunk.pages.iter();
            let index = pages.position(|p| p.used == 0 && p.state == PageState::Locked)?;
            Some((key, index))
        });
        let Some((key, index)) = spare else {
            return false;
        };
        if let Some(chunk) = self.chunks.get_mut(&key) {
            chunk.decommit(index);
        }
        self.remove_if_unused(key);
        true
    }

    /// Stops using the chunks this process inherited, if it was forked. A
    /// child gets the memory but not the locks. Values already there keep
    /// working.
    fn notice_fork(&mut self) {
        // The fork handler clears `owner`. The id also catches a child made
        // without running the handlers.
        let pid = Some(std::process::id());
        if self.owner == pid {
            return;
        }
        self.owner = pid;
        self.chunks.retain(|_, chunk| {
            chunk.is_inherited = true;
            for index in 0..chunk.pages.len() {
                let page = &chunk.pages[index];
                if page.used == 0 && page.state != PageState::Reserved {
                    chunk.decommit(index);
                }
            }
            chunk.pages.iter().any(|p| p.used > 0)
        });
    }
}

/// What a value needs: a number of granules, starting at a multiple of `step`.
#[derive(Clone, Copy)]
struct Run {
    granules: usize,
    step: usize,
}

struct Chunk {
    base: *mut u8,
    total: usize,
    data: *mut u8,
    page_size: usize,
    pages: Vec<Page>,
    /// Kept out of core dumps, as far as the platform allows.
    is_excluded: bool,
    /// From before a fork, so not locked in this process.
    is_inherited: bool,
}

// SAFETY: A chunk owns its mapping, and is only used with the arena locked.
unsafe impl Send for Chunk {}

impl Chunk {
    fn new(policy: Policy) -> Result<Self> {
        let page_size = platform::page_size();
        let guard = if cfg!(feature = "guard-pages") {
            page_size
        } else {
            0
        };
        let total = CHUNK_PAGES * page_size + 2 * guard;
        let base = platform::reserve(total)?;
        // From here on, dropping `chunk` cleans up.
        let mut chunk = Self {
            base,
            total,
            // SAFETY: `guard` is less than `total`
            data: unsafe { base.add(guard) },
            page_size,
            pages: (0..CHUNK_PAGES).map(|_| Page::new(page_size)).collect(),
            is_excluded: false,
            is_inherited: false,
        };
        match platform::exclude_from_dumps(base, total) {
            Ok(()) => chunk.is_excluded = true,
            Err(e) if policy.is_strict() => return Err(e),
            Err(_) => {}
        }
        Ok(chunk)
    }

    fn page_ptr(&self, index: usize) -> *mut u8 {
        // SAFETY: `index` is below CHUNK_PAGES, so this stays in the mapping
        unsafe { self.data.add(index * self.page_size) }
    }

    fn commit(&mut self, index: usize, policy: Policy) -> Result<Locking> {
        platform::commit(self.page_ptr(index), self.page_size)?;
        self.pages[index].state = PageState::Unlocked;
        let locking = self.lock(index, policy);
        if locking.is_err() {
            self.decommit(index);
        }
        locking
    }

    /// Tries to lock a committed page. Only an error under a strict policy.
    fn lock(&mut self, index: usize, policy: Policy) -> Result<Locking> {
        let locking = super::lock_for(policy, self.page_ptr(index), self.page_size)?;
        // With the feature off nothing gets locked, and there is no point in
        // trying again.
        if !matches!(locking, Locking::Refused(_)) {
            self.pages[index].state = PageState::Locked;
        }
        Ok(locking)
    }

    fn decommit(&mut self, index: usize) {
        let ptr = self.page_ptr(index);
        if self.pages[index].state == PageState::Locked && cfg!(feature = "mlock") {
            super::unlock(ptr, self.page_size);
        }
        platform::decommit(ptr, self.page_size);
        self.pages[index].state = PageState::Reserved;
    }

    fn take(&mut self, index: usize, start: usize, run: Run) -> *mut u8 {
        self.pages[index].set(start, run.granules, true);
        // SAFETY: `start` is a granule of this page
        unsafe { self.page_ptr(index).add(start * GRANULE) }
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        // Every page was decommitted, and so unlocked, before this.
        platform::release(self.base, self.total);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PageState {
    /// Address space only.
    Reserved,
    /// In use, but the system refused to lock it.
    Unlocked,
    /// In use and locked, or as good as it gets without the `mlock` feature.
    Locked,
}

struct Page {
    state: PageState,
    /// Whether each granule is taken.
    taken: Vec<bool>,
    used: usize,
}

impl Page {
    fn new(page_size: usize) -> Self {
        Self {
            state: PageState::Reserved,
            taken: vec![false; page_size / GRANULE],
            used: 0,
        }
    }

    /// Finds the first free run, as the index of its first granule.
    fn find(&self, run: Run) -> Option<usize> {
        if self.taken.len() - self.used < run.granules {
            return None;
        }
        let mut start = 0;
        while let Some(granules) = self.taken.get(start..start + run.granules) {
            match granules.iter().rposition(|&taken| taken) {
                None => return Some(start),
                Some(last) => start = (start + last + 1).next_multiple_of(run.step),
            }
        }
        None
    }

    fn set(&mut self, start: usize, granules: usize, taken: bool) {
        self.taken[start..start + granules].fill(taken);
        if taken {
            self.used += granules;
        } else {
            self.used -= granules;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(granules: usize, step: usize) -> Run {
        Run { granules, step }
    }

    #[test]
    fn a_run_is_found_in_the_first_gap_that_holds_it() {
        let mut page = Page::new(8 * GRANULE);
        assert_eq!(page.find(run(8, 1)), Some(0));
        assert_eq!(page.find(run(9, 1)), None);

        page.set(1, 1, true);
        page.set(4, 1, true);
        assert_eq!(page.find(run(1, 1)), Some(0));
        assert_eq!(page.find(run(2, 1)), Some(2));
        assert_eq!(page.find(run(3, 1)), Some(5));
        assert_eq!(page.find(run(4, 1)), None);
    }

    #[test]
    fn a_run_starts_at_a_multiple_of_its_step() {
        let mut page = Page::new(8 * GRANULE);
        page.set(0, 1, true);
        assert_eq!(page.find(run(1, 4)), Some(4));
        page.set(4, 1, true);
        assert_eq!(page.find(run(1, 4)), None);
        assert_eq!(page.find(run(1, 2)), Some(2));
    }
}
