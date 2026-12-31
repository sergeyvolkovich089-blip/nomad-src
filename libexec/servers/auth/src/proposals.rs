//! The one change of the accounts that waits for its user: a program without
//! passwords asks for it, the login program shows it, asks for them and makes
//! it (include/proto/users.nidl, `PROPOSE`).

use authabi::users::{
    UserEdit, USERS_E_BAD_FIELD, USERS_E_BUSY, USERS_E_CANCELLED, USERS_E_NO_USER, USERS_PROPOSE_ADD, USERS_PROPOSE_PASSWORD,
    USERS_PROPOSE_REMOVE, USERS_PROPOSE_UPDATE,
};

use crate::userdb::proper_edit;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Waiting,
    /// On the login program's screen.
    Shown,
    Done(u64),
}

struct Proposal {
    badge: u64,
    id: u64,
    kind: u64,
    fields: u64,
    edit: UserEdit,
    state: State,
}

#[derive(Default)]
pub struct Proposals {
    last: u64,
    one: Option<Proposal>,
}

impl Proposals {
    /// PROPOSE by `badge`: the new proposal's id.
    pub fn propose(&mut self, badge: u64, kind: u64, fields: u64, mut edit: UserEdit) -> Result<u64, u64> {
        if self.one.as_ref().is_some_and(|p| p.state == State::Shown) {
            return Err(USERS_E_BUSY);
        }
        let good = match kind {
            USERS_PROPOSE_ADD => proper_edit(&edit, None),
            USERS_PROPOSE_UPDATE => fields != 0 && proper_edit(&edit, Some(fields)),
            USERS_PROPOSE_REMOVE | USERS_PROPOSE_PASSWORD => true,
            _ => false,
        };
        if !good {
            return Err(USERS_E_BAD_FIELD);
        }
        (edit.actor, edit.actor_password, edit.password) = ([0; 32], [0; 64], [0; 64]);
        let fields = if kind == USERS_PROPOSE_UPDATE { fields } else { 0 };
        self.last += 1;
        self.one = Some(Proposal { badge, id: self.last, kind, fields, edit, state: State::Waiting });
        Ok(self.last)
    }

    /// PROPOSAL_STATE: the outcome once there is one.
    pub fn state(&mut self, badge: u64, id: u64, withdraw: bool) -> Option<u64> {
        let Some(p) = self.one.as_ref().filter(|p| p.badge == badge && p.id == id) else {
            return Some(USERS_E_CANCELLED);
        };
        match p.state {
            State::Done(outcome) => {
                self.one = None;
                Some(outcome)
            }
            // What the user is confirming is the user's to end.
            State::Waiting if withdraw => {
                self.one = None;
                Some(USERS_E_CANCELLED)
            }
            _ => None,
        }
    }

    /// PROPOSAL_NEXT: id, kind, fields and the change. A login program that
    /// was started again finds the one its predecessor showed.
    pub fn next(&mut self) -> Result<(u64, u64, u64, UserEdit), u64> {
        match self.one.as_mut() {
            Some(p) if !matches!(p.state, State::Done(_)) => {
                p.state = State::Shown;
                Ok((p.id, p.kind, p.fields, p.edit))
            }
            _ => Err(USERS_E_NO_USER),
        }
    }

    /// PROPOSAL_CLOSE. Whoever asked may be gone: that is no error.
    pub fn close(&mut self, id: u64, outcome: u64) {
        if let Some(p) = self.one.as_mut().filter(|p| p.id == id) {
            p.state = State::Done(outcome);
        }
    }

    /// The client is gone, and its proposal with it.
    pub fn gone(&mut self, badge: u64) {
        if self.one.as_ref().is_some_and(|p| p.badge == badge) {
            self.one = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use authabi::users::{USERS_FIELD_DISPLAY, USERS_FIELD_FLAGS, USERS_FIELD_RIGHTS, USERS_FLAG_LOCKED_OUT, USERS_OK};

    fn edit(name: &str, display: &str) -> UserEdit {
        let mut e = UserEdit::ZERO;
        e.name[..name.len()].copy_from_slice(name.as_bytes());
        e.display[..display.len()].copy_from_slice(display.as_bytes());
        e.password[..6].copy_from_slice(b"secret");
        e.uid = 1001;
        e
    }

    #[test]
    fn a_proposal_goes_to_the_screen_and_back() {
        let mut p = Proposals::default();
        assert_eq!(p.next().err(), Some(USERS_E_NO_USER));
        let id = p.propose(7, USERS_PROPOSE_ADD, 5, edit("olena", "Олена")).unwrap();
        assert_eq!(p.state(7, id, false), None);
        let (shown, kind, fields, e) = p.next().unwrap();
        assert_eq!((shown, kind, fields), (id, USERS_PROPOSE_ADD, 0));
        assert_eq!((e.password, &e.name[..6]), ([0; 64], &b"olena\0"[..]));
        // On the screen: nobody changes what the user reads, or takes it away.
        assert_eq!(p.propose(7, USERS_PROPOSE_REMOVE, 0, edit("", "")), Err(USERS_E_BUSY));
        assert_eq!(p.propose(8, USERS_PROPOSE_REMOVE, 0, edit("", "")), Err(USERS_E_BUSY));
        assert_eq!(p.state(7, id, true), None);
        assert!(p.next().is_ok());
        p.close(id + 1, USERS_OK);
        assert_eq!(p.state(7, id, false), None);
        p.close(id, USERS_OK);
        assert_eq!(p.next().err(), Some(USERS_E_NO_USER));
        assert_eq!(p.state(8, id, false), Some(USERS_E_CANCELLED));
        assert_eq!(p.state(7, id, false), Some(USERS_OK));
        assert_eq!(p.state(7, id, false), Some(USERS_E_CANCELLED));
    }

    #[test]
    fn a_later_one_takes_the_place_and_a_dead_client_leaves_it() {
        let mut p = Proposals::default();
        let first = p.propose(7, USERS_PROPOSE_REMOVE, 0, edit("", "")).unwrap();
        let second = p.propose(8, USERS_PROPOSE_PASSWORD, 0, edit("", "")).unwrap();
        assert_ne!(first, second);
        assert_eq!(p.state(7, first, false), Some(USERS_E_CANCELLED));
        p.gone(7);
        assert_eq!(p.state(8, second, false), None);
        assert_eq!(p.state(8, second, true), Some(USERS_E_CANCELLED));
        let third = p.propose(8, USERS_PROPOSE_REMOVE, 0, edit("", "")).unwrap();
        assert!(p.next().is_ok());
        p.gone(8);
        assert_eq!(p.next().err(), Some(USERS_E_NO_USER));
        p.close(third, USERS_OK); // the user confirmed it all the same
        assert_eq!(p.state(8, third, false), Some(USERS_E_CANCELLED));
        assert!(p.propose(9, USERS_PROPOSE_REMOVE, 0, edit("", "")).is_ok());
    }

    #[test]
    fn what_would_be_refused_is_not_shown() {
        let mut p = Proposals::default();
        let bad = Err(USERS_E_BAD_FIELD);
        for name in ["", "Olena", "1st", "a b", "sixteen-letters-"] {
            assert_eq!(p.propose(7, USERS_PROPOSE_ADD, 0, edit(name, "x")), bad, "{name}");
        }
        // A line break would draw a line of its own on the screen.
        assert_eq!(p.propose(7, USERS_PROPOSE_ADD, 0, edit("olena", "x\ny")), bad);
        assert_eq!(p.propose(7, USERS_PROPOSE_UPDATE, USERS_FIELD_DISPLAY, edit("", "x\ny")), bad);
        assert!(p.propose(7, USERS_PROPOSE_UPDATE, USERS_FIELD_RIGHTS, edit("", "x\ny")).is_ok());
        assert_eq!(p.propose(7, USERS_PROPOSE_UPDATE, 0, edit("", "")), bad);
        assert_eq!(p.propose(7, USERS_PROPOSE_UPDATE, 1 << 20, edit("", "")), bad);
        let mut flags = edit("", "");
        flags.flags = USERS_FLAG_LOCKED_OUT as u32;
        assert!(p.propose(7, USERS_PROPOSE_UPDATE, USERS_FIELD_FLAGS, flags).is_ok());
        flags.flags = 1 << 9;
        assert_eq!(p.propose(7, USERS_PROPOSE_UPDATE, USERS_FIELD_FLAGS, flags), bad);
        assert_eq!(p.propose(7, 0, 0, edit("olena", "")), bad);
        assert_eq!(p.propose(7, 5, 0, edit("olena", "")), bad);
    }
}
