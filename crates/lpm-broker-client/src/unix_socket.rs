//! Acceptance-test-only Unix domain socket transport for [`crate::BrokerClient`].

use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use lpm_broker_protocol::{
    BrokerError, BrokerErrorCode, BrokerWireRequestRef, BrokerWireResponse, HelloRequest,
    NoticeRequest, decode_frame, encode_frame,
};

use crate::{BrokerTransport, TransportError, validate_hello_reply};

/// Synchronous Unix-socket transport talking to [`crate::fake_agent::FakeBrokerAgent`].
pub struct UnixSocketTransport {
    socket_path: PathBuf,
    stream: Option<UnixStream>,
    hello_verified: bool,
}

impl UnixSocketTransport {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            stream: None,
            hello_verified: false,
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
            self.hello_verified = false;
        }
        Ok(self.stream.as_mut().expect("connected above"))
    }
}

impl BrokerTransport for UnixSocketTransport {
    fn round_trip(
        &mut self,
        request: BrokerWireRequestRef<'_>,
        timeout: Duration,
    ) -> Result<BrokerWireResponse, TransportError> {
        if !request.is_hello() && !self.hello_verified {
            return Err(TransportError::Broker(BrokerError::default_for(
                BrokerErrorCode::HelperOff,
            )));
        }

        let stream = self.connect().map_err(TransportError::Broker)?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        if let Err(err) = encode_frame(stream, &request) {
            self.stream = None;
            self.hello_verified = false;
            if err.contains("Broken pipe") || err.contains("Connection reset") {
                return Err(TransportError::Interrupted);
            }
            return Err(TransportError::Broker(BrokerError::new(
                BrokerErrorCode::HelperUnresponsive,
                err,
            )));
        }

        match decode_frame::<BrokerWireResponse>(stream) {
            Ok(resp) => {
                if request.is_hello() {
                    match &resp {
                        BrokerWireResponse::Hello(hello_resp)
                            if validate_hello_reply(hello_resp).is_ok() =>
                        {
                            self.hello_verified = true;
                        }
                        _ => {
                            self.stream = None;
                            self.hello_verified = false;
                        }
                    }
                }
                Ok(resp)
            }
            Err(err) => {
                self.stream = None;
                self.hello_verified = false;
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

    fn is_connection_hello_verified(&self) -> bool {
        self.stream.is_some() && self.hello_verified
    }

    fn send_notices_nonblocking(&mut self, notices: &[NoticeRequest], client_version: &str) {
        if notices.is_empty() {
            return;
        }
        // Use a dedicated short-timeout connection and verify `hello` before
        // sending the batch of notices, never stalling longer than 50 ms on a
        // slow peer.
        let Ok(mut stream) = UnixStream::connect(&self.socket_path) else {
            return;
        };
        let short_timeout = Duration::from_millis(50);
        let _ = stream.set_write_timeout(Some(short_timeout));
        let _ = stream.set_read_timeout(Some(short_timeout));
        let hello = HelloRequest::current(client_version);
        if encode_frame(&mut stream, &BrokerWireRequestRef::Hello(&hello)).is_err() {
            return;
        }
        let Ok(BrokerWireResponse::Hello(hello_resp)) =
            decode_frame::<BrokerWireResponse>(&mut stream)
        else {
            return;
        };
        if validate_hello_reply(&hello_resp).is_err() {
            return;
        }
        for notice in notices {
            if encode_frame(&mut stream, &BrokerWireRequestRef::Notice(notice)).is_err() {
                break;
            }
            let _ = decode_frame::<BrokerWireResponse>(&mut stream);
        }
    }

    fn reset(&mut self) {
        self.stream = None;
        self.hello_verified = false;
    }
}
