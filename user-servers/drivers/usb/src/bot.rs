//! USB Mass Storage Bulk-Only Transport. Each command owns the
//! complete CBW, data and CSW sequence on its interface.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferError {
    Stall,
    Disconnected,
    Io,
}

pub trait BulkTransport {
    fn bulk_out(&mut self, bytes: &[u8]) -> Result<usize, TransferError>;
    fn bulk_in(&mut self, bytes: &mut [u8]) -> Result<usize, TransferError>;
    fn clear_halt(&mut self, input: bool) -> Result<(), TransferError>;
    fn reset(&mut self) -> Result<(), TransferError>;
    /// GET MAX LUN (class request 0xFE). A device with one LUN may
    /// answer with STALL; the transport reports that as `Stall` after
    /// clearing the control pipe.
    fn max_lun(&mut self) -> Result<u8, TransferError>;
}

pub enum Data<'a> {
    None,
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRequest,
    InvalidResponse,
    CommandFailed,
    Transfer(TransferError),
}

pub struct Bot<T> {
    transport: T,
    next_tag: u32,
    recovery_needed: bool,
}

impl<T: BulkTransport> Bot<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            next_tag: 1,
            recovery_needed: false,
        }
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// The highest LUN the device serves. STALL and out-of-range answers
    /// mean a single LUN, as the BOT specification allows.
    pub fn max_lun(&mut self) -> Result<u8, Error> {
        match self.transport.max_lun() {
            Ok(lun) if lun <= 15 => Ok(lun),
            Ok(_) | Err(TransferError::Stall) => Ok(0),
            Err(error) => Err(Error::Transfer(error)),
        }
    }

    pub fn execute(&mut self, lun: u8, cdb: &[u8], data: Data<'_>) -> Result<usize, Error> {
        if lun > 15 || cdb.is_empty() || cdb.len() > 16 {
            return Err(Error::InvalidRequest);
        }
        let (length, direction) = match &data {
            Data::None => (0, 0),
            Data::In(bytes) => (bytes.len(), 0x80),
            Data::Out(bytes) => (bytes.len(), 0),
        };
        let expected = u32::try_from(length).map_err(|_| Error::InvalidRequest)?;
        if self.recovery_needed {
            self.recover().map_err(Error::Transfer)?;
        }

        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1);
        let mut cbw = [0; 31];
        cbw[..4].copy_from_slice(b"USBC");
        cbw[4..8].copy_from_slice(&tag.to_le_bytes());
        cbw[8..12].copy_from_slice(&expected.to_le_bytes());
        cbw[12] = direction;
        cbw[13] = lun;
        cbw[14] = cdb.len() as u8;
        cbw[15..15 + cdb.len()].copy_from_slice(cdb);

        self.recovery_needed = true;
        let result = self.exchange(&cbw, tag, expected, data);
        match result {
            Ok(_) | Err(Error::CommandFailed) => self.recovery_needed = false,
            Err(Error::Transfer(TransferError::Disconnected)) => {}
            Err(_) => {
                let _ = self.recover();
            }
        }
        result
    }

    fn exchange(&mut self, cbw: &[u8; 31], tag: u32, expected: u32, data: Data<'_>) -> Result<usize, Error> {
        if self.transport.bulk_out(cbw).map_err(Error::Transfer)? != cbw.len() {
            return Err(Error::InvalidResponse);
        }
        let input = matches!(data, Data::In(_));
        let moved = match data {
            Data::None => 0,
            Data::In(bytes) => {
                let transfer = self.transport.bulk_in(bytes);
                self.data_phase(transfer, true)?
            }
            Data::Out(bytes) => {
                let transfer = self.transport.bulk_out(bytes);
                self.data_phase(transfer, false)?
            }
        };

        let mut csw = [0; 13];
        let length = match self.transport.bulk_in(&mut csw) {
            Err(TransferError::Stall) => {
                self.transport.clear_halt(true).map_err(Error::Transfer)?;
                self.transport.bulk_in(&mut csw).map_err(Error::Transfer)?
            }
            result => result.map_err(Error::Transfer)?,
        };
        if length != csw.len() || csw[..4] != *b"USBS" || csw[4..8] != tag.to_le_bytes() {
            return Err(Error::InvalidResponse);
        }
        let residue = u32::from_le_bytes(csw[8..12].try_into().unwrap());
        if residue > expected || moved > expected as usize {
            return Err(Error::InvalidResponse);
        }
        let processed = (expected - residue) as usize;
        match csw[12] {
            0 if (input && moved == processed) || (!input && moved >= processed) => Ok(processed),
            1 => Err(Error::CommandFailed),
            _ => Err(Error::InvalidResponse),
        }
    }

    fn data_phase(&mut self, result: Result<usize, TransferError>, input: bool) -> Result<usize, Error> {
        match result {
            Ok(length) => Ok(length),
            Err(TransferError::Stall) => {
                self.transport.clear_halt(input).map_err(Error::Transfer)?;
                Ok(0)
            }
            Err(error) => Err(Error::Transfer(error)),
        }
    }

    fn recover(&mut self) -> Result<(), TransferError> {
        self.transport.reset()?;
        self.transport.clear_halt(true)?;
        self.transport.clear_halt(false)?;
        self.recovery_needed = false;
        Ok(())
    }
}
