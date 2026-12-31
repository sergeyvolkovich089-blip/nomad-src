#[cfg(any(kmod, umod))]
use alloc::vec::Vec;
use alloc::{boxed::Box, sync::Arc};
use core::{
    any::Any,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use ax_sync::SpinLock;
#[cfg(any(kmod, umod))]
use usb_if::endpoint::{IsoPacketResult, TransferStatus};
use usb_if::{
    descriptor::EndpointType,
    endpoint::{EndpointInfo, RequestId, TransferCompletion, TransferRequest},
    err::TransferError,
};

#[cfg(any(kmod, umod))]
use super::transfer::Transfer;

mod ctrl;

pub(crate) trait EndpointOp: Send + Any + 'static {
    fn submit_request(&mut self, request: TransferRequest) -> Result<RequestId, TransferError>;

    fn reclaim_request(
        &mut self,
        id: RequestId,
    ) -> Option<Result<TransferCompletion, TransferError>>;

    fn register_waker(&self, id: RequestId, cx: &mut Context<'_>);

    fn cancel_request(&mut self, _id: RequestId) -> Result<(), TransferError> {
        Err(TransferError::NotSupported)
    }

    fn reset(&mut self) -> EndpointResetFuture {
        Box::pin(async { Err(TransferError::NotSupported) })
    }

    /// Nomad patch: whether the request's time limit has passed.
    fn expired(&self, _id: RequestId) -> bool {
        false
    }

    /// Nomad patch: takes the endpoint's ring back from the controller.
    fn stop(&mut self) -> EndpointResetFuture {
        Box::pin(async { Err(TransferError::NotSupported) })
    }

    /// Nomad patch: completes every request as cancelled after [`Self::stop`].
    fn retire_stopped(&mut self) {}

    /// Nomad patch: makes a stopped endpoint usable again.
    fn restart(&mut self) -> EndpointResetFuture {
        Box::pin(async { Err(TransferError::NotSupported) })
    }

    /// Nomad patch: brings a control endpoint back after a failed
    /// transfer, if the controller halted it.
    fn recover_control(&mut self) -> EndpointResetFuture {
        Box::pin(async { Ok(()) })
    }
}

pub type EndpointResetFuture =
    Pin<Box<dyn Future<Output = Result<(), TransferError>> + Send + 'static>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EndpointLifecycle {
    Active,
    Revoked,
    Disconnected,
}

struct EndpointInner {
    raw: Box<dyn EndpointOp>,
    lifecycle: EndpointLifecycle,
}

#[derive(Clone)]
pub struct EndpointHandle {
    info: EndpointInfo,
    inner: Arc<SpinLock<EndpointInner>>,
}

impl EndpointHandle {
    #[cfg(any(kmod, umod))]
    pub(crate) fn new(info: EndpointInfo, raw: impl EndpointOp) -> Self {
        Self {
            info,
            inner: Arc::new(SpinLock::new(EndpointInner {
                raw: Box::new(raw),
                lifecycle: EndpointLifecycle::Active,
            })),
        }
    }

    pub fn info(&self) -> EndpointInfo {
        self.info
    }

    pub fn submit(&self, request: TransferRequest) -> Result<RequestId, TransferError> {
        self.validate_request(&request)?;
        let mut inner = self.inner.lock();
        match inner.lifecycle {
            EndpointLifecycle::Active => inner.raw.submit_request(request),
            EndpointLifecycle::Revoked => Err(TransferError::EndpointRevoked),
            EndpointLifecycle::Disconnected => Err(TransferError::Disconnected),
        }
    }

    pub fn reclaim(&self, id: RequestId) -> Result<Option<TransferCompletion>, TransferError> {
        match self.inner.lock().raw.reclaim_request(id) {
            Some(result) => result.map(Some),
            None => Ok(None),
        }
    }

    pub fn poll_request(
        &self,
        id: RequestId,
        cx: &mut Context<'_>,
    ) -> Poll<Result<TransferCompletion, TransferError>> {
        let mut inner = self.inner.lock();
        match inner.raw.reclaim_request(id) {
            Some(res) => Poll::Ready(res),
            None => {
                inner.raw.register_waker(id, cx);
                match inner.raw.reclaim_request(id) {
                    Some(res) => Poll::Ready(res),
                    None => Poll::Pending,
                }
            }
        }
    }

    pub fn cancel(&self, id: RequestId) -> Result<(), TransferError> {
        self.inner.lock().raw.cancel_request(id)
    }

    /// Resets host-controller state for this endpoint after a successful
    /// `CLEAR_FEATURE(ENDPOINT_HALT)` request.
    pub fn reset(&self) -> EndpointResetFuture {
        self.inner.lock().raw.reset()
    }

    pub async fn wait(
        &self,
        request: TransferRequest,
    ) -> Result<TransferCompletion, TransferError> {
        let id = self.submit(request)?;
        EndpointRequestFuture { id, endpoint: self }.await
    }

    /// Nomad patch: one control transfer. A failure never leaves the pipe
    /// halted (a STALL of an optional request is normal), and a device
    /// that never answers costs the time limit, not the whole driver.
    pub(crate) async fn control(
        &self,
        request: TransferRequest,
    ) -> Result<TransferCompletion, TransferError> {
        let id = self.submit(request)?;
        let error = match (ControlRequestFuture { id, endpoint: self }).await {
            Some(Ok(done)) => return Ok(done),
            Some(Err(error)) => error,
            None => match self.abort(id).await {
                Some(Ok(done)) => return Ok(done),
                Some(Err(TransferError::Cancelled)) | None => return Err(TransferError::Timeout),
                Some(Err(error)) => error,
            },
        };
        let recover = self.inner.lock().raw.recover_control();
        if let Err(failed) = recover.await {
            warn!("control endpoint not recovered after {error}: {failed}");
        }
        Err(error)
    }

    /// Nomad patch: stops the endpoint and gives up its requests; returns
    /// what became of `id` (it may have completed at the last moment).
    /// Afterwards the controller no longer touches the buffers. If it
    /// refuses to stop, they are still its own: then this never returns,
    /// and the caller's own limit decides.
    pub async fn abort(
        &self,
        id: RequestId,
    ) -> Option<Result<TransferCompletion, TransferError>> {
        let stop = self.inner.lock().raw.stop();
        let stopped = stop.await;
        let result = self.inner.lock().raw.reclaim_request(id);
        if let Err(error) = stopped {
            // A halted endpoint cannot be stopped, but its request is over.
            if result.is_some() {
                return result;
            }
            warn!("endpoint does not stop: {error}");
            return core::future::pending().await;
        }
        let restart = {
            let mut inner = self.inner.lock();
            inner.raw.retire_stopped();
            inner.raw.restart()
        };
        if let Err(error) = restart.await {
            warn!("endpoint does not restart: {error}");
        }
        match result {
            Some(Ok(done)) => Some(Ok(done)),
            // "Stopped" is the abort itself, not an error of the device.
            Some(Err(_)) => Some(Err(TransferError::Cancelled)),
            None => self.inner.lock().raw.reclaim_request(id),
        }
    }

    #[allow(unused)]
    pub(crate) fn with_raw_mut<T: EndpointOp, R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut inner = self.inner.lock();
        let d = inner.raw.as_mut() as &mut dyn Any;
        f(d.downcast_mut::<T>()
            .expect("EndpointHandle downcast_mut failed"))
    }

    pub(crate) fn revoke(&self) {
        self.inner.lock().lifecycle = EndpointLifecycle::Revoked;
    }

    pub(crate) fn disconnect(&self) {
        self.inner.lock().lifecycle = EndpointLifecycle::Disconnected;
    }

    pub(crate) fn reactivate(&self) {
        self.inner.lock().lifecycle = EndpointLifecycle::Active;
    }

    fn validate_request(&self, request: &TransferRequest) -> Result<(), TransferError> {
        let request_type = match request {
            TransferRequest::Control { .. } => EndpointType::Control,
            TransferRequest::Bulk { .. } => EndpointType::Bulk,
            TransferRequest::Interrupt { .. } => EndpointType::Interrupt,
            TransferRequest::Isochronous { .. } => EndpointType::Isochronous,
        };
        if request_type == self.info.transfer_type {
            Ok(())
        } else {
            Err(TransferError::InvalidEndpoint)
        }
    }
}

struct EndpointRequestFuture<'a> {
    id: RequestId,
    endpoint: &'a EndpointHandle,
}

impl Future for EndpointRequestFuture<'_> {
    type Output = Result<TransferCompletion, TransferError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.endpoint.poll_request(this.id, cx)
    }
}

/// `None` when the request's time limit passed first. The limit is seen
/// only when polled: an executor that polls on wake-ups alone needs a
/// timer of its own (and then provides no `KernelOp::now`).
struct ControlRequestFuture<'a> {
    id: RequestId,
    endpoint: &'a EndpointHandle,
}

impl Future for ControlRequestFuture<'_> {
    type Output = Option<Result<TransferCompletion, TransferError>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.endpoint.poll_request(self.id, cx) {
            Poll::Ready(result) => Poll::Ready(Some(result)),
            Poll::Pending if self.endpoint.inner.lock().raw.expired(self.id) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(any(kmod, umod))]
pub(crate) fn transfer_to_completion(id: RequestId, transfer: Transfer) -> TransferCompletion {
    let iso_packets = match &transfer.kind {
        usb_if::endpoint::TransferKind::Isochronous { packet_lengths } => packet_lengths
            .iter()
            .copied()
            .zip(transfer.iso_packet_actual_lengths.iter().copied())
            .map(|(requested_length, actual_length)| IsoPacketResult {
                requested_length,
                actual_length,
                status: TransferStatus::Completed,
            })
            .collect(),
        _ => Vec::new(),
    };

    TransferCompletion {
        request_id: id,
        status: TransferStatus::Completed,
        actual_length: transfer.transfer_len,
        iso_packets,
    }
}
