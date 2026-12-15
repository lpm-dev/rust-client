//! Acceptance-test-only Unix domain socket transport for [`crate::BrokerClient`].

use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use lpm_broker_protocol::{
    BrokerError, BrokerErrorCode, BrokerWireRequest, BrokerWireResponse, NoticeRequest,
    decode_frame, encode_frame,
};

use crate::{BrokerTransport, TransportError};

/// Synchronous Unix-socket transport talking to [`crate::fake_agent::FakeBrokerAgent`].
pub struct UnixSocketTransport {
    socket_path: PathBuf,
    stream: Option<UnixStream>,
}

impl UnixSocketTransport {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            stream: None,
        }
    }

    fn connect(&mut self) -> Result<&mut UnixStream, BrokerError> {
        if self.stream.is_none() {
            let stream = UnixStream::connect(&self.socket_path).map_err(|err| {
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) {
                    BrokerError::default_for(BrokerErrorCode::HelperOff)
                } else {
                    BrokerError::new(
                        BrokerErrorCode::HelperOff,
                        format!("failed to connect to acceptance broker socket: {err}"),
                    )
                }
            })?;
            self.stream = Some(stream);
        }
        Ok(self.stream.as_mut().expect("connected above"))
    }
}

impl BrokerTransport for UnixSocketTransport {
    fn round_trip(
        &mut self,
        request: &BrokerWireRequest,
        timeout: Duration,
    ) -> Result<BrokerWireResponse, TransportError> {
        let stream = self.connect().map_err(TransportError::Broker)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        if let Err(err) = encode_frame(stream, request) {
            self.stream = None;
            if err.contains("Broken pipe") || err.contains("Connection reset") {
                return Err(TransportError::Interrupted);
            }
            return Err(TransportError::Broker(BrokerError::new(
                BrokerErrorCode::HelperUnresponsive,
                err,
            )));
        }

        match decode_frame::<BrokerWireResponse>(stream) {
            Ok(resp) => Ok(resp),
            Err(err) => {
                self.stream = None;
                if err.contains("failed to fill whole buffer")
                    || err.contains("Connection reset")
                    || err.contains("UnexpectedEof")
                {
                    Err(TransportError::Interrupted)
                } else if err.contains("timed out")
                    || err.contains("Resource temporarily unavailable")
                    || err.contains("WouldBlock")
                {
                    Err(TransportError::Broker(BrokerError::default_for(
                        BrokerErrorCode::HelperUnresponsive,
                    )))
                } else {
                    Err(TransportError::Broker(BrokerError::new(
                        BrokerErrorCode::HelperIncompatible,
                        err,
                    )))
                }
            }
        }
    }

    fn send_notice_nonblocking(&mut self, notice: &NoticeRequest) {
        let Ok(mut stream) = UnixStream::connect(&self.socket_path) else {
            return;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let wire = BrokerWireRequest::Notice(notice.clone());
        if encode_frame(&mut stream, &wire).is_ok() {
            let _ = decode_frame::<BrokerWireResponse>(&mut stream);
        }
    }

    fn reset(&mut self) {
        self.stream = None;
    }
}
