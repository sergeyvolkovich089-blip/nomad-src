//! The object id map, with libwayland's id rules.
//!
//! Ids below [`SERVER_ID_START`] are allocated by the client, ids from
//! it upward by the server. The allocating side reuses freed ids first
//! and otherwise appends; the other side may only insert at a free slot
//! or exactly at the end (`wl_map_insert_at`), which keeps the table
//! dense and stops a peer from making us allocate a 4-billion-entry
//! vector with one forged id.

use alloc::vec::Vec;

/// The first server-allocated id.
pub const SERVER_ID_START: u32 = 0xff00_0000;

/// Which side allocates an id range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    Client,
    Server,
}

impl Range {
    /// The range an id falls in.
    pub fn of(id: u32) -> Range {
        if id >= SERVER_ID_START { Range::Server } else { Range::Client }
    }
}

/// The map.
pub struct ObjectMap<T> {
    client: Vec<Option<T>>,
    server: Vec<Option<T>>,
    free_client: Vec<u32>,
    free_server: Vec<u32>,
}

impl<T> Default for ObjectMap<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ObjectMap<T> {
    pub fn new() -> Self {
        ObjectMap { client: Vec::new(), server: Vec::new(), free_client: Vec::new(), free_server: Vec::new() }
    }

    fn slot(&self, id: u32) -> Option<(Range, usize)> {
        if id == 0 {
            return None;
        }
        Some(match Range::of(id) {
            // Client ids start at 1 (0 is the null object).
            Range::Client => (Range::Client, id as usize - 1),
            Range::Server => (Range::Server, (id - SERVER_ID_START) as usize),
        })
    }

    fn table(&self, r: Range) -> &Vec<Option<T>> {
        match r {
            Range::Client => &self.client,
            Range::Server => &self.server,
        }
    }

    fn table_mut(&mut self, r: Range) -> &mut Vec<Option<T>> {
        match r {
            Range::Client => &mut self.client,
            Range::Server => &mut self.server,
        }
    }

    /// Allocates an id in `range` (the allocating side).
    pub fn alloc(&mut self, range: Range, value: T) -> u32 {
        let free = match range {
            Range::Client => self.free_client.pop(),
            Range::Server => self.free_server.pop(),
        };
        let base = match range {
            Range::Client => 1,
            Range::Server => SERVER_ID_START,
        };
        let t = self.table_mut(range);
        match free {
            Some(id) => {
                t[(id - base) as usize] = Some(value);
                id
            }
            None => {
                t.push(Some(value));
                base + (t.len() as u32 - 1)
            }
        }
    }

    /// Inserts at a peer-chosen id (the other side). Fails unless the
    /// slot is free or exactly one past the end.
    pub fn insert_at(&mut self, id: u32, value: T) -> Result<(), T> {
        let Some((r, i)) = self.slot(id) else { return Err(value) };
        let t = self.table_mut(r);
        if i == t.len() {
            t.push(Some(value));
            Ok(())
        } else if i < t.len() && t[i].is_none() {
            t[i] = Some(value);
            // The peer reused an id we may have queued as free.
            match r {
                Range::Client => self.free_client.retain(|&f| f != id),
                Range::Server => self.free_server.retain(|&f| f != id),
            }
            Ok(())
        } else {
            Err(value)
        }
    }

    pub fn get(&self, id: u32) -> Option<&T> {
        let (r, i) = self.slot(id)?;
        self.table(r).get(i)?.as_ref()
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut T> {
        let (r, i) = self.slot(id)?;
        self.table_mut(r).get_mut(i)?.as_mut()
    }

    /// Removes an entry; the id becomes reusable by its allocator.
    pub fn remove(&mut self, id: u32) -> Option<T> {
        let (r, i) = self.slot(id)?;
        let v = self.table_mut(r).get_mut(i)?.take()?;
        match r {
            Range::Client => self.free_client.push(id),
            Range::Server => self.free_server.push(id),
        }
        Some(v)
    }

    /// Every live `(id, value)`.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        let c = self.client.iter().enumerate().filter_map(|(i, v)| v.as_ref().map(|v| (i as u32 + 1, v)));
        let s = self
            .server
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.as_ref().map(|v| (SERVER_ID_START + i as u32, v)));
        c.chain(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_follow_libwayland_rules() {
        let mut m = ObjectMap::new();
        assert_eq!(m.alloc(Range::Client, 'a'), 1);
        assert_eq!(m.alloc(Range::Client, 'b'), 2);
        assert_eq!(m.alloc(Range::Server, 'x'), SERVER_ID_START);
        assert_eq!(m.remove(1), Some('a'));
        assert_eq!(m.alloc(Range::Client, 'c'), 1, "freed ids are reused");
        // The peer side: only free slots or the end.
        let mut peer = ObjectMap::new();
        assert!(peer.insert_at(1, ()).is_ok());
        assert!(peer.insert_at(3, ()).is_err(), "no gaps");
        assert!(peer.insert_at(1, ()).is_err(), "no overwrite");
        assert!(peer.insert_at(0, ()).is_err());
        assert!(peer.insert_at(2, ()).is_ok());
        peer.remove(1);
        assert!(peer.insert_at(1, ()).is_ok());
        assert_eq!(peer.iter().count(), 2);
    }
}
