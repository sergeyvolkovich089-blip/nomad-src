//! How many objects of each kind the kernel has room for.
//!
//! The tables are made once at boot and never grow: giving an object back
//! must not need memory. Their sizes come from one number, the programs the
//! machine's memory can carry, so that no table ends long before the others.
//! They used to be numbers of their own: 256 wait queues stood under 1024
//! channels, which take two each, and the thirteenth program started from a
//! shell was refused with nine tenths of the memory free.

/// Memory a small program takes with its stack, tables and buffers, in 4 KiB
/// pages. Less only makes tables nobody fills.
const PROGRAM_PAGES: usize = 128;
/// A machine of any size carries as many.
const PROGRAMS_MIN: usize = 256;

/// The sizes of the kernel's tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub procs: usize,
    /// A space may outlive its process a little, as may a group and a pool.
    pub spaces: usize,
    pub groups: usize,
    pub pools: usize,
    pub tcbs: usize,
    pub channels: usize,
    /// Two for a channel, one for a sleep handle.
    pub queues: usize,
    /// Live ranges of `MEM_ALLOC` and the devices' windows.
    pub frames: usize,
}

impl Room {
    /// For a machine of `pages` pages of memory and `tasks` threads at most.
    pub const fn new(pages: usize, tasks: usize) -> Self {
        let fits = pages / PROGRAM_PAGES;
        // Every program has a thread at least.
        let most = if fits < tasks { fits } else { tasks };
        let programs = if most < PROGRAMS_MIN { PROGRAMS_MIN } else { most };
        // A program started from a shell holds four channels, two sleep
        // handles and eight ranges, those its servers keep for it included.
        let channels = 8 * programs;
        Self {
            procs: programs,
            spaces: 2 * programs,
            groups: 2 * programs,
            pools: 2 * programs,
            tcbs: tasks + programs,
            channels,
            queues: 2 * channels + 4 * programs,
            frames: 4096 + 12 * programs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASKS: usize = 4096;
    const GIB: usize = 1 << 18;

    #[test]
    fn every_channel_there_is_room_for_has_its_two_queues() {
        for pages in [0, GIB / 4, GIB, 2 * GIB, 16 * GIB, 1024 * GIB] {
            let room = Room::new(pages, TASKS);
            assert!(room.queues >= 2 * room.channels + 2 * room.procs, "{room:?}");
            assert!(room.channels >= 4 * room.procs && room.frames >= 8 * room.procs, "{room:?}");
            assert!(room.spaces >= room.procs && room.groups >= room.procs && room.pools >= room.procs, "{room:?}");
            assert!(room.tcbs >= TASKS, "{room:?}");
        }
    }

    #[test]
    fn the_programs_follow_the_memory_up_to_the_threads() {
        assert_eq!(Room::new(0, TASKS).procs, 256);
        assert_eq!(Room::new(GIB, TASKS).procs, 2048);
        assert_eq!(Room::new(2 * GIB, TASKS).procs, TASKS);
        assert_eq!(Room::new(1024 * GIB, TASKS).procs, TASKS);
    }
}
