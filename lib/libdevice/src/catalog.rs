//! The catalog: srv-dev's door as a directory of device objects.

use crate::{Channel, Error, Interface, VOID};
use devabi::{
    dev_class_key, dev_name_hash, dev_selector, DevDescriptor, DEV_OK, DEV_OP_CLAIM_CLASS,
    DEV_OP_DESCRIBE, DEV_OP_PROVIDE, DEV_SEL_ANY, DEV_SEL_DEVICE, DEV_SEL_INDEX, DEV_SEL_NAME,
};

/// Which instance of a class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Select<'a> {
    /// The first instance that can serve (catalog order).
    Any,
    /// The instance with this index within the class (`stream1` = 1).
    Index(u64),
    /// The instance with this catalog id (an ECAM id, or a provider id).
    Device(u64),
    /// The instance with this name: an automatic `<stem><n>` name or a
    /// configured alias (`console`). A name carries its class.
    Name(&'a str),
}

impl Select<'_> {
    /// The `CLAIM_CLASS` selector word.
    pub fn word(&self) -> u64 {
        match *self {
            Select::Any => DEV_SEL_ANY,
            Select::Index(i) => dev_selector(DEV_SEL_INDEX, i),
            Select::Device(id) => dev_selector(DEV_SEL_DEVICE, id),
            Select::Name(n) => dev_selector(DEV_SEL_NAME, dev_name_hash(n.as_bytes())),
        }
    }
}

/// A claimed instance: its catalog id and the client cap on its
/// service (moved into the caller's table by the reply).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claimed {
    pub id: u64,
    pub cap: u64,
}

/// An instance's catalog card (`DESCRIBE`): what it is, not yet
/// claimed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    pub id: u64,
    pub desc: DevDescriptor,
}

/// A registered provider: its catalog id and its index within the
/// class (its automatic name is `<stem><index>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Provided {
    pub id: u64,
    pub index: u64,
}

/// srv-dev's door.
pub struct Catalog<C: Channel> {
    door: C,
    tag: u64,
}

impl<C: Channel> Catalog<C> {
    pub fn new(door: C) -> Self {
        Self { door, tag: 0 }
    }

    fn next_tag(&mut self) -> u64 {
        self.tag = self.tag.wrapping_add(1);
        self.tag
    }

    fn ask(&mut self, op: u64, key: u64, select: Select<'_>, caps: [u64; 4]) -> Result<devabi::Reply, Error> {
        let tag = self.next_tag();
        let (data, caps) = self.door.call([op, tag, key, select.word()], caps)?;
        let reply = devabi::Reply::decode(&data, &caps);
        if reply.tag != tag {
            return Err(Error::Protocol);
        }
        if reply.status != DEV_OK {
            return Err(Error::Status(reply.status));
        }
        Ok(reply)
    }

    /// Claims an instance of `class` serving at least `version` (`0`
    /// = any; `class` `0` with a name or an id: the selector carries
    /// the class).
    pub fn claim_at(&mut self, class: u32, version: u16, select: Select<'_>) -> Result<Claimed, Error> {
        let reply = self.ask(DEV_OP_CLAIM_CLASS, dev_class_key(class, version), select, [VOID; 4])?;
        if reply.out_cap == VOID {
            return Err(Error::Protocol);
        }
        Ok(Claimed { id: reply.result0, cap: reply.out_cap })
    }

    /// Claims an instance of `class`, any version.
    pub fn claim(&mut self, class: u32, select: Select<'_>) -> Result<Claimed, Error> {
        self.claim_at(class, 0, select)
    }

    /// Claims an instance of the interface `I` at `I::VERSION` or newer.
    pub fn open<I: Interface>(&mut self, select: Select<'_>) -> Result<Claimed, Error> {
        self.claim_at(I::CLASS, I::VERSION, select)
    }

    /// Claims an instance by name alone (the name carries the class).
    pub fn open_name(&mut self, name: &str) -> Result<Claimed, Error> {
        self.claim(0, Select::Name(name))
    }

    /// An instance's card without claiming it (`class` `0` with a name
    /// or an id).
    pub fn describe(&mut self, class: u32, select: Select<'_>) -> Result<Card, Error> {
        let reply = self.ask(DEV_OP_DESCRIBE, dev_class_key(class, 0), select, [VOID; 4])?;
        Ok(Card { id: reply.result0, desc: DevDescriptor::unpack(reply.result1) })
    }

    /// Registers `endpoint` (a cap word carrying `MINT|TRANSFER`, moved
    /// to srv-dev) as a provider of `I`. `badge` is the badge every
    /// client of it is minted with (`0` = the claimer's own brand).
    pub fn provide<I: Interface>(&mut self, endpoint: u64, badge: u64) -> Result<Provided, Error> {
        let tag = self.next_tag();
        let key = dev_class_key(I::CLASS, I::VERSION);
        let (data, caps) = self.door.call([DEV_OP_PROVIDE, tag, key, badge], [endpoint, VOID, VOID, VOID])?;
        let reply = devabi::Reply::decode(&data, &caps);
        if reply.tag != tag {
            return Err(Error::Protocol);
        }
        if reply.status != DEV_OK {
            return Err(Error::Status(reply.status));
        }
        Ok(Provided { id: reply.result0, index: reply.result1 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeChannel;
    use crate::{ClockIface, StreamIface};

    #[test]
    fn a_named_claim_rides_class_zero_and_the_name_hash() {
        let mut ch = FakeChannel::default();
        ch.answer([1, DEV_OK, 0x18, 0], [0x7_0000_0000_0009, VOID, VOID, VOID]);
        let mut cat = Catalog::new(ch);
        let got = cat.open_name("console").unwrap();
        assert_eq!(got, Claimed { id: 0x18, cap: 0x7_0000_0000_0009 });
        let (data, caps) = cat.door.calls[0];
        assert_eq!(data[0], DEV_OP_CLAIM_CLASS);
        assert_eq!(data[2], 0, "a name carries its class");
        assert_eq!(devabi::dev_selector_split(data[3]), (DEV_SEL_NAME, dev_name_hash(b"console")));
        assert_eq!(caps, [VOID; 4]);
    }

    #[test]
    fn typed_open_states_the_class_and_refusals_surface() {
        let mut ch = FakeChannel::default();
        ch.answer([1, devabi::DEV_E_NO_INSTANCE, 0, 0], [VOID; 4]);
        ch.answer([2, DEV_OK, 5, 0], [VOID; 4]); // ok but no cap
        ch.answer([9, DEV_OK, 5, 0], [3, VOID, VOID, VOID]); // wrong tag
        let mut cat = Catalog::new(ch);
        assert_eq!(
            cat.open::<StreamIface>(Select::Index(3)),
            Err(Error::Status(devabi::DEV_E_NO_INSTANCE))
        );
        assert_eq!(cat.door.calls[0].0[2], dev_class_key(devabi::DEV_CLASS_STREAM, 1));
        assert_eq!(
            devabi::dev_selector_split(cat.door.calls[0].0[3]),
            (DEV_SEL_INDEX, 3)
        );
        assert_eq!(cat.open::<ClockIface>(Select::Any), Err(Error::Protocol));
        assert_eq!(cat.door.calls[1].0[3], DEV_SEL_ANY);
        assert_eq!(cat.open::<ClockIface>(Select::Any), Err(Error::Protocol));
    }

    #[test]
    fn provide_moves_the_endpoint_and_answers_the_index() {
        let mut ch = FakeChannel::default();
        ch.answer([1, DEV_OK, devabi::DEV_PROVIDER_BIT | 2, 1], [VOID; 4]);
        let mut cat = Catalog::new(ch);
        let p = cat.provide::<StreamIface>(0x7_0000_0000_0004, 0).unwrap();
        assert_eq!(p.index, 1);
        assert_eq!(
            cat.door.calls[0].0,
            [DEV_OP_PROVIDE, 1, dev_class_key(devabi::DEV_CLASS_STREAM, 1), 0]
        );
        assert_eq!(cat.door.calls[0].1[0], 0x7_0000_0000_0004);
    }

    struct Npu;
    impl Interface for Npu {
        const CLASS: u32 = devabi::dev_class_ext(0x10EE, 1);
        const VERSION: u16 = 2;
        const STEM: &'static [u8] = b"npu";
    }

    #[test]
    fn an_extension_interface_states_its_version_and_cards_decode() {
        let mut ch = FakeChannel::default();
        ch.answer([1, devabi::DEV_E_VERSION, 0, 0], [VOID; 4]);
        let card = DevDescriptor { class: Npu::CLASS, version: 3, index: 1, state: 1, source: 2 };
        ch.answer([2, DEV_OK, 0x1_0000_0004, card.pack()], [VOID; 4]);
        let mut cat = Catalog::new(ch);
        assert_eq!(cat.open::<Npu>(Select::Any), Err(Error::Status(devabi::DEV_E_VERSION)));
        assert_eq!(devabi::dev_class_key_split(cat.door.calls[0].0[2]), Some((Npu::CLASS, 2)));
        let got = cat.describe(0, Select::Name("npu1")).unwrap();
        assert_eq!(got, Card { id: 0x1_0000_0004, desc: card });
        assert_eq!(cat.door.calls[1].0[0], DEV_OP_DESCRIBE);
    }
}
