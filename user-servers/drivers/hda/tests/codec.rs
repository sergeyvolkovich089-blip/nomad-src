//! The walk through a codec, on the widgets of a real one (an ALC887 as
//! Linux describes it) and on small made-up graphs.

use drv_hda::codec::{Codec, Jack, Kind, Link, Silent};
use std::collections::HashMap;

#[derive(Default, Clone)]
struct Node {
    parameters: HashMap<u32, u32>,
    config: u32,
    inputs: Vec<u32>,
    /// What the driver has set.
    power: u32,
    stream: u32,
    format: u32,
    selected: Option<u32>,
    pin: u32,
    eapd: u32,
    amp_out: Option<u32>,
    amp_in: HashMap<u32, u32>,
}

/// A codec made of answers. It starts asleep.
#[derive(Default)]
struct Fake {
    nodes: HashMap<u8, Node>,
    silent: bool,
    order: Vec<(u8, u32)>,
}

impl Link for Fake {
    fn verb(&mut self, codec: u8, node: u8, verb: u32) -> Result<u32, Silent> {
        assert_eq!(codec, 0);
        assert!(verb < 1 << 20);
        if self.silent {
            return Err(Silent);
        }
        let n = self.nodes.get_mut(&node).unwrap_or_else(|| panic!("a verb to node {node:#x}, which is not there"));
        let (id, payload) = (verb >> 8, verb & 0xFF);
        if verb >> 16 == 0x2 {
            n.format = verb & 0xFFFF;
            return Ok(0);
        }
        if verb >> 16 == 0x3 {
            let level = verb & 0xFF;
            assert_eq!(verb >> 12 & 0b11, 0b11, "both sides");
            if verb & 1 << 15 != 0 {
                n.amp_out = Some(level);
            }
            if verb & 1 << 14 != 0 {
                n.amp_in.insert(verb >> 8 & 0xF, level);
            }
            return Ok(0);
        }
        match id {
            0xF00 => return Ok(n.parameters.get(&payload).copied().unwrap_or(0)),
            0xF02 => {
                let four = n.inputs.iter().skip(payload as usize).take(4);
                return Ok(four.enumerate().fold(0, |word, (i, node)| word | node << (i * 8)));
            }
            0xF05 => return Ok(n.power << 4 | n.power),
            0xF1C => return Ok(n.config),
            0x701 => n.selected = Some(payload),
            0x705 => n.power = payload,
            0x706 => n.stream = payload,
            0x707 => n.pin = payload,
            0x70C => n.eapd = payload,
            _ => panic!("verb {verb:#x}"),
        }
        self.order.push((node, id));
        Ok(0)
    }

    fn rest(&mut self, _micros: u32) {}
}

fn hex(text: &str) -> u32 {
    let digits = text.trim_start_matches("0x");
    let end = digits.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(digits.len());
    u32::from_str_radix(&digits[..end], 16).unwrap()
}

fn amp_word(line: &str) -> u32 {
    let field = |name: &str| line.split(name).nth(1).map_or(0, hex);
    field("ofs=") | field("nsteps=") << 8 | field("stepsize=") << 16 | field("mute=") << 31
}

/// Reads Linux's /proc/asound/card*/codec#*.
fn from_linux(text: &str) -> Fake {
    let mut fake = Fake::default();
    let mut node = 0u8;
    let mut in_list = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = line.strip_prefix("Node ") {
            node = hex(rest) as u8;
            let n = fake.nodes.entry(node).or_default();
            n.parameters.insert(0x09, hex(line.split("wcaps ").nth(1).unwrap()));
            n.power = 3;
        } else if in_list {
            let n = fake.nodes.get_mut(&node).unwrap();
            n.inputs = trimmed.split_whitespace().map(|t| hex(t.trim_end_matches('*'))).collect();
        } else if let Some(n) = fake.nodes.get_mut(&node) {
            if trimmed.starts_with("Amp-In caps: ofs") {
                n.parameters.insert(0x0D, amp_word(trimmed));
            } else if trimmed.starts_with("Amp-Out caps: ofs") {
                n.parameters.insert(0x12, amp_word(trimmed));
            } else if let Some(rest) = trimmed.strip_prefix("Pincap ") {
                n.parameters.insert(0x0C, hex(rest));
            } else if let Some(rest) = trimmed.strip_prefix("Pin Default ") {
                n.config = hex(rest);
            } else if let Some(rest) = trimmed.strip_prefix("Connection: ") {
                n.parameters.insert(0x0E, rest.parse().unwrap());
                in_list = true;
                continue;
            }
        }
        in_list = false;
    }
    let (first, last) = (fake.nodes.keys().min().copied().unwrap(), fake.nodes.keys().max().copied().unwrap());
    let vendor = text.lines().find_map(|l| l.strip_prefix("Vendor Id: ")).map_or(0, hex);
    head(&mut fake, vendor, first, last - first + 1);
    fake
}

/// The root and one audio group with the widgets `first..first + count`.
fn head(fake: &mut Fake, vendor: u32, first: u8, count: u8) {
    fake.nodes.insert(0, Node { parameters: HashMap::from([(0x00, vendor), (0x04, 0x0001_0001)]), ..Node::default() });
    let group = HashMap::from([(0x05, 1), (0x04, (first as u32) << 16 | count as u32)]);
    fake.nodes.insert(1, Node { parameters: group, power: 3, ..Node::default() });
}

fn widget(kind: u32, caps: u32, inputs: &[u32]) -> Node {
    let listed = if inputs.is_empty() { 0 } else { 1 << 8 };
    Node {
        parameters: HashMap::from([(0x09, kind << 20 | caps | listed), (0x0E, inputs.len() as u32)]),
        inputs: inputs.to_vec(),
        ..Node::default()
    }
}

fn pin(config: u32, inputs: &[u32]) -> Node {
    let mut n = widget(4, 0, inputs);
    n.parameters.insert(0x0C, 1 << 4);
    n.config = config;
    n
}

const FORMAT: u16 = 0x0011;

#[test]
fn an_alc887_plays_from_one_converter_to_both_jacks() {
    let mut fake = from_linux(include_str!("alc887.txt"));
    let codec = Codec::read(&mut fake, 0).unwrap().unwrap();
    assert_eq!(codec.id, 0x10EC_0887);
    assert_eq!(codec.widgets.len(), 0x25);
    assert_eq!(codec.widget(0x0C).unwrap().inputs, [0x02, 0x0B]);
    assert_eq!(codec.widget(0x0B).unwrap().inputs.len(), 10);

    let routes = codec.route();
    let found: Vec<_> = routes.iter().map(|r| (r.jack, r.steps.clone())).collect();
    assert_eq!(
        found,
        [
            (Jack::LineOut, vec![(0x14, 0), (0x0C, 0), (0x02, 0)]),
            (Jack::Headphone, vec![(0x1B, 0), (0x0C, 0), (0x02, 0)]),
        ]
    );

    codec.open(&mut fake, &routes, 5, FORMAT).unwrap();
    let node = |n: u8| &fake.nodes[&n];
    assert_eq!((node(0x02).stream, node(0x02).format), (0x50, FORMAT as u32));
    assert_eq!(node(0x02).amp_out, Some(0x40), "0 dB is the top step here");
    assert_eq!(node(0x0C).amp_in, HashMap::from([(0, 0x00), (1, 0x80)]), "the loopback of the inputs stays shut");
    assert_eq!((node(0x14).amp_out, node(0x14).pin, node(0x14).eapd), (Some(0), 0x40, 2));
    assert_eq!((node(0x1B).amp_out, node(0x1B).pin, node(0x1B).eapd), (Some(0), 0xC0, 2));
    assert_eq!(node(0x1B).selected, Some(0), "Linux had left it on another mixer");
    assert_eq!([1, 0x02, 0x14, 0x1B].map(|n| node(n).power), [0; 4]);
    // The digital output, the microphones and the jacks nobody soldered.
    for n in [0x11, 0x15, 0x18, 0x19, 0x1A, 0x1E] {
        assert_eq!((node(n).pin, node(n).amp_out), (0, None), "{n:#x}");
    }
}

#[test]
fn a_pin_opens_after_everything_before_it() {
    let mut fake = from_linux(include_str!("alc887.txt"));
    let codec = Codec::read(&mut fake, 0).unwrap().unwrap();
    fake.order.clear();
    codec.open(&mut fake, &codec.route()[..1], 1, FORMAT).unwrap();
    let at = |what: (u8, u32)| fake.order.iter().position(|&o| o == what).unwrap();
    assert!(at((0x02, 0x706)) < at((0x14, 0x70C)));
    assert_eq!(fake.order.last(), Some(&(0x14, 0x707)));
}

#[test]
fn a_loop_in_the_graph_ends() {
    let mut fake = Fake::default();
    fake.nodes.insert(2, widget(2, 0, &[3]));
    fake.nodes.insert(3, widget(2, 0, &[2]));
    fake.nodes.insert(4, pin(0x0101_4010, &[2]));
    head(&mut fake, 1, 2, 3);
    let codec = Codec::read(&mut fake, 0).unwrap().unwrap();
    assert!(codec.route().is_empty());
}

#[test]
fn jacks_that_cannot_share_get_a_converter_each() {
    let mut fake = Fake::default();
    fake.nodes.insert(2, widget(0, 0, &[]));
    fake.nodes.insert(3, widget(0, 0, &[]));
    fake.nodes.insert(4, pin(0x0101_4010, &[2]));
    fake.nodes.insert(5, pin(0x9017_0110, &[3]));
    head(&mut fake, 1, 2, 4);
    let codec = Codec::read(&mut fake, 0).unwrap().unwrap();
    let routes = codec.route();
    assert_eq!(routes.iter().map(|r| (r.jack, r.converter())).collect::<Vec<_>>(), [(Jack::LineOut, 2), (Jack::Speaker, 3)]);
    codec.open(&mut fake, &routes, 1, FORMAT).unwrap();
    assert_eq!([2, 3].map(|n: u8| fake.nodes[&n].stream), [0x10, 0x10], "both play the one stream");
}

#[test]
fn a_range_in_a_connection_list_is_spelled_out() {
    let mut fake = Fake::default();
    for n in 2..=6 {
        fake.nodes.insert(n, widget(0, 0, &[]));
    }
    fake.nodes.insert(7, widget(3, 0, &[2, 0x80 | 5, 6]));
    head(&mut fake, 1, 2, 6);
    let codec = Codec::read(&mut fake, 0).unwrap().unwrap();
    assert_eq!(codec.widget(7).unwrap().kind, Kind::Selector);
    assert_eq!(codec.widget(7).unwrap().inputs, [2, 3, 4, 5, 6]);
}

#[test]
fn a_modem_and_a_silent_codec_are_no_sound_cards() {
    let mut fake = Fake::default();
    head(&mut fake, 1, 2, 0);
    fake.nodes.get_mut(&1).unwrap().parameters.insert(0x05, 2);
    assert!(Codec::read(&mut fake, 0).unwrap().is_none());
    fake.silent = true;
    assert_eq!(Codec::read(&mut fake, 0).err(), Some(Silent));
}
