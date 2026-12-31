//! A codec's widgets and the way of the sound through them (HD Audio
//! 1.0a, chapter 7).
//!
//! A codec is a graph: converters make the analog signal, mixers and
//! selectors pass it on, pins are the jacks. Each widget names the ones
//! it can listen to. The board's firmware says in every pin's default
//! configuration what is soldered to it. [`Codec::read`] reads the graph,
//! [`Codec::route`] finds a converter for every output jack, and
//! [`Codec::open`] switches those ways on and closes the side entrances.

use alloc::vec::Vec;

/// The codec or the controller does not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Silent;

/// Carries verbs to a codec.
pub trait Link {
    /// Sends the 20-bit `verb` to `node` and returns the response.
    fn verb(&mut self, codec: u8, node: u8, verb: u32) -> Result<u32, Silent>;
    /// Lets at least `micros` microseconds pass.
    fn rest(&mut self, micros: u32);
}

// Verbs with an 8-bit payload.
const GET_PARAMETER: u32 = 0xF00;
const GET_CONNECTIONS: u32 = 0xF02;
const GET_POWER: u32 = 0xF05;
const GET_CONFIG: u32 = 0xF1C;
const SET_CONNECTION: u32 = 0x701;
const SET_POWER: u32 = 0x705;
const SET_STREAM: u32 = 0x706;
const SET_PIN: u32 = 0x707;
const SET_EAPD: u32 = 0x70C;
// Verbs with a 16-bit payload.
const SET_FORMAT: u32 = 0x2;
const SET_AMP: u32 = 0x3;

// Parameters.
const VENDOR: u32 = 0x00;
const CHILDREN: u32 = 0x04;
const GROUP_TYPE: u32 = 0x05;
const WIDGET: u32 = 0x09;
const PIN: u32 = 0x0C;
const AMP_IN: u32 = 0x0D;
const CONNECTIONS: u32 = 0x0E;
const AMP_OUT: u32 = 0x12;

const AUDIO_GROUP: u32 = 1;

// Widget capabilities.
const HAS_AMP_IN: u32 = 1 << 1;
const HAS_AMP_OUT: u32 = 1 << 2;
const OWN_AMP: u32 = 1 << 3;
const HAS_CONNECTIONS: u32 = 1 << 8;
const DIGITAL: u32 = 1 << 9;
const HAS_POWER: u32 = 1 << 10;

// Pin capabilities.
const PIN_HEADPHONE: u32 = 1 << 3;
const PIN_OUTPUT: u32 = 1 << 4;
const PIN_EAPD: u32 = 1 << 16;

// Pin control.
const DRIVE_OUTPUT: u32 = 0x40;
const DRIVE_HEADPHONE: u32 = 0x80;

/// The longest way from a jack to a converter. Real codecs need three
/// steps; the bound is for a graph with a loop in it.
const DEPTH: usize = 8;
/// How often a widget is asked whether it is awake, 100 µs apart.
const POWER_LOOKS: u32 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Converter,
    Mixer,
    Selector,
    Pin,
    /// Of no use for playback.
    Other,
}

/// What an amplifier can do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Amp {
    /// The step that changes nothing (0 dB).
    pub neutral: u8,
    /// The highest step.
    pub steps: u8,
}

impl Amp {
    fn from_word(word: u32) -> Amp {
        Amp { neutral: (word & 0x7F) as u8, steps: (word >> 8 & 0x7F) as u8 }
    }

    /// The gain to play at: 0 dB, and never above it. Somebody may wear
    /// headphones.
    fn gain(self) -> u32 {
        self.neutral.min(self.steps) as u32
    }
}

#[derive(Clone, Debug)]
pub struct Widget {
    pub node: u8,
    pub kind: Kind,
    pub digital: bool,
    has_power: bool,
    amp_in: Option<Amp>,
    amp_out: Option<Amp>,
    /// The widgets it can listen to, in the order it numbers them.
    pub inputs: Vec<u8>,
    pin: u32,
    config: u32,
}

/// What the board has soldered to a pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Jack {
    LineOut,
    Speaker,
    Headphone,
}

impl Widget {
    /// The jack behind an analog output pin. `None`: no output, or
    /// nothing is connected to it.
    pub fn jack(&self) -> Option<Jack> {
        const NOTHING: u32 = 1;
        if self.kind != Kind::Pin || self.digital || self.pin & PIN_OUTPUT == 0 || self.config >> 30 == NOTHING {
            return None;
        }
        match self.config >> 20 & 0xF {
            0 => Some(Jack::LineOut),
            1 => Some(Jack::Speaker),
            2 => Some(Jack::Headphone),
            _ => None,
        }
    }
}

/// The way of the sound to one jack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub jack: Jack,
    /// From the pin to the converter: a widget and which of its inputs
    /// leads on (the converter's own is 0).
    pub steps: Vec<(u8, u8)>,
}

impl Route {
    pub fn converter(&self) -> u8 {
        self.steps.last().map_or(0, |s| s.0)
    }
}

#[derive(Clone, Debug)]
pub struct Codec {
    pub address: u8,
    /// `vendor << 16 | device`.
    pub id: u32,
    group: u8,
    pub widgets: Vec<Widget>,
}

fn short(verb: u32, payload: u32) -> u32 {
    verb << 8 | payload & 0xFF
}

fn long(verb: u32, payload: u32) -> u32 {
    verb << 16 | payload & 0xFFFF
}

impl Codec {
    /// Reads the codec at `address`. `None`: it has no audio function (a
    /// modem).
    pub fn read(link: &mut impl Link, address: u8) -> Result<Option<Codec>, Silent> {
        let mut ask = |node, parameter| link.verb(address, node, short(GET_PARAMETER, parameter));
        let id = ask(0, VENDOR)?;
        let mut group = None;
        for node in children(ask(0, CHILDREN)?) {
            if ask(node, GROUP_TYPE)? & 0xFF == AUDIO_GROUP {
                group = Some(node);
                break;
            }
        }
        let Some(group) = group else { return Ok(None) };
        let nodes = children(ask(group, CHILDREN)?);
        let common = (ask(group, AMP_IN)?, ask(group, AMP_OUT)?);
        let mut codec = Codec { address, id, group, widgets: Vec::new() };
        // A sleeping group answers questions about its widgets, but not
        // every codec does it truthfully.
        codec.wake(link, group)?;
        for node in nodes {
            codec.widgets.push(read_widget(link, address, node, common)?);
        }
        Ok(Some(codec))
    }

    pub fn widget(&self, node: u8) -> Option<&Widget> {
        self.widgets.iter().find(|w| w.node == node)
    }

    /// A way for every connected analog output. All of them play the same
    /// sound, so they share one converter where the graph allows it.
    pub fn route(&self) -> Vec<Route> {
        let mut routes: Vec<Route> = Vec::new();
        for (pin, jack) in self.widgets.iter().filter_map(|w| Some((w, w.jack()?))) {
            let used: Vec<u8> = routes.iter().map(Route::converter).collect();
            let shared = |node: u8| used.contains(&node);
            let steps = self.find(pin.node, &shared).or_else(|| self.find(pin.node, &|_| true));
            if let Some(steps) = steps {
                routes.push(Route { jack, steps });
            }
        }
        routes
    }

    /// The shortest way from `node` to an analog converter `wanted`.
    fn find(&self, node: u8, wanted: &dyn Fn(u8) -> bool) -> Option<Vec<(u8, u8)>> {
        (1..=DEPTH).find_map(|depth| self.walk(node, wanted, depth))
    }

    fn walk(&self, node: u8, wanted: &dyn Fn(u8) -> bool, depth: usize) -> Option<Vec<(u8, u8)>> {
        let widget = self.widget(node).filter(|w| !w.digital)?;
        if widget.kind == Kind::Converter {
            return wanted(node).then(|| Vec::from([(node, 0)]));
        }
        if widget.kind == Kind::Other || depth == 0 {
            return None;
        }
        widget.inputs.iter().enumerate().find_map(|(i, &next)| {
            // Another jack is where sound enters, not where it is made.
            if self.widget(next)?.kind == Kind::Pin {
                return None;
            }
            let mut steps = Vec::from([(node, i as u8)]);
            steps.extend(self.walk(next, wanted, depth - 1)?);
            Some(steps)
        })
    }

    /// Switches the ways on, at 0 dB. The converters listen to `stream`
    /// in `format` (the controller's format word). The pins come last:
    /// what is upstream has settled when they open.
    pub fn open(&self, link: &mut impl Link, routes: &[Route], stream: u8, format: u16) -> Result<(), Silent> {
        for route in routes {
            for &(node, input) in route.steps.iter().rev() {
                let Some(widget) = self.widget(node) else { continue };
                if widget.has_power {
                    self.wake(link, node)?;
                }
                match widget.kind {
                    Kind::Converter => {
                        self.send(link, node, long(SET_FORMAT, format as u32))?;
                        self.send(link, node, short(SET_STREAM, (stream as u32) << 4))?;
                    }
                    Kind::Selector | Kind::Pin if widget.inputs.len() > 1 => {
                        self.send(link, node, short(SET_CONNECTION, input as u32))?;
                    }
                    _ => {}
                }
                self.set_inputs(link, widget, input)?;
                if let Some(amp) = widget.amp_out {
                    self.send(link, node, long(SET_AMP, OUTPUT_AMP | BOTH_SIDES | amp.gain()))?;
                }
                if widget.kind == Kind::Pin {
                    self.open_pin(link, widget, route.jack)?;
                }
            }
        }
        Ok(())
    }

    /// A mixer hears all its inputs at once: only the way's own stays
    /// open. Others have one amplifier for the input they listen to.
    fn set_inputs(&self, link: &mut impl Link, widget: &Widget, input: u8) -> Result<(), Silent> {
        let Some(amp) = widget.amp_in.filter(|_| widget.kind != Kind::Pin) else { return Ok(()) };
        for i in 0..widget.inputs.len().min(16) as u32 {
            let open = i == input as u32;
            if open || widget.kind == Kind::Mixer {
                let level = if open { amp.gain() } else { MUTE };
                self.send(link, widget.node, long(SET_AMP, INPUT_AMP | BOTH_SIDES | i << 8 | level))?;
            }
        }
        Ok(())
    }

    fn open_pin(&self, link: &mut impl Link, pin: &Widget, jack: Jack) -> Result<(), Silent> {
        if pin.pin & PIN_EAPD != 0 {
            // The external amplifier behind the pin.
            self.send(link, pin.node, short(SET_EAPD, 0x02))?;
        }
        let headphone = jack == Jack::Headphone && pin.pin & PIN_HEADPHONE != 0;
        let drive = DRIVE_OUTPUT | if headphone { DRIVE_HEADPHONE } else { 0 };
        self.send(link, pin.node, short(SET_PIN, drive))
    }

    fn send(&self, link: &mut impl Link, node: u8, verb: u32) -> Result<(), Silent> {
        link.verb(self.address, node, verb).map(|_| ())
    }

    /// Full power. A node that does not say so in time is used anyway:
    /// some report their state wrongly and work.
    fn wake(&self, link: &mut impl Link, node: u8) -> Result<(), Silent> {
        self.send(link, node, short(SET_POWER, 0))?;
        for _ in 0..POWER_LOOKS {
            if link.verb(self.address, node, short(GET_POWER, 0))? >> 4 & 0xF == 0 {
                break;
            }
            link.rest(100);
        }
        Ok(())
    }

    /// The function group's node.
    pub fn group(&self) -> u8 {
        self.group
    }
}

const OUTPUT_AMP: u32 = 1 << 15;
const INPUT_AMP: u32 = 1 << 14;
const BOTH_SIDES: u32 = 0b11 << 12;
const MUTE: u32 = 1 << 7;

/// The nodes a CHILDREN answer names.
fn children(word: u32) -> impl Iterator<Item = u8> {
    let first = word >> 16 & 0xFF;
    (first..(first + (word & 0xFF)).min(0x100)).map(|n| n as u8)
}

fn read_widget(link: &mut impl Link, address: u8, node: u8, common: (u32, u32)) -> Result<Widget, Silent> {
    let mut ask = |parameter| link.verb(address, node, short(GET_PARAMETER, parameter));
    let caps = ask(WIDGET)?;
    let kind = match caps >> 20 & 0xF {
        0 => Kind::Converter,
        2 => Kind::Mixer,
        3 => Kind::Selector,
        4 => Kind::Pin,
        _ => Kind::Other,
    };
    let mut amp = |present, parameter, shared| -> Result<Option<Amp>, Silent> {
        if caps & present == 0 {
            return Ok(None);
        }
        let word = if caps & OWN_AMP != 0 { ask(parameter)? } else { shared };
        Ok(Some(Amp::from_word(word)))
    };
    let amp_in = amp(HAS_AMP_IN, AMP_IN, common.0)?;
    let amp_out = amp(HAS_AMP_OUT, AMP_OUT, common.1)?;
    let (pin, config) = if kind == Kind::Pin {
        (ask(PIN)?, link.verb(address, node, short(GET_CONFIG, 0))?)
    } else {
        (0, 0)
    };
    let inputs = if caps & HAS_CONNECTIONS != 0 { read_inputs(link, address, node)? } else { Vec::new() };
    Ok(Widget {
        node,
        kind,
        digital: caps & DIGITAL != 0,
        has_power: caps & HAS_POWER != 0,
        amp_in,
        amp_out,
        inputs,
        pin,
        config,
    })
}

/// The connection list: four 8-bit entries to an answer, or two 16-bit
/// ones. An entry with its top bit set means "up to this one".
fn read_inputs(link: &mut impl Link, address: u8, node: u8) -> Result<Vec<u8>, Silent> {
    let word = link.verb(address, node, short(GET_PARAMETER, CONNECTIONS))?;
    let (count, wide) = (word & 0x7F, word & 0x80 != 0);
    let (per_answer, bits) = if wide { (2, 16) } else { (4, 8) };
    let range = 1u32 << (bits - 1);
    let mut inputs: Vec<u8> = Vec::new();
    let mut answer = 0;
    for i in 0..count {
        if i % per_answer == 0 {
            answer = link.verb(address, node, short(GET_CONNECTIONS, i))?;
        }
        let entry = answer >> (i % per_answer * bits) & ((1 << bits) - 1);
        let to = (entry & (range - 1)) as u8;
        match inputs.last() {
            Some(&from) if entry & range != 0 && from < to => inputs.extend(from + 1..=to),
            _ => inputs.push(to),
        }
    }
    Ok(inputs)
}
