use rmcp::{
    model::{ClientJsonRpcMessage, ClientRequest, ErrorCode, ErrorData, ServerJsonRpcMessage},
    transport::Transport,
    RoleServer,
};
use std::future::Future;

/// Reject discovery probes so clients fall back to the SDK's initialize handshake.
pub(super) async fn with_discovery_fallback<T>(
    mut transport: T,
) -> Result<impl Transport<RoleServer, Error = T::Error>, T::Error>
where
    T: Transport<RoleServer>,
{
    loop {
        match transport.receive().await {
            Some(ClientJsonRpcMessage::Request(request))
                if matches!(
                    &request.request,
                    ClientRequest::CustomRequest(probe) if probe.method == "server/discover"
                ) =>
            {
                transport
                    .send(ServerJsonRpcMessage::error(
                        ErrorData::new(ErrorCode::METHOD_NOT_FOUND, "Method not found", None),
                        request.id,
                    ))
                    .await?;
            }
            first_message => {
                return Ok(PrefixedTransport {
                    inner: transport,
                    first_message: Some(first_message),
                });
            }
        }
    }
}

struct PrefixedTransport<T> {
    inner: T,
    // EOF is a prefetched result too; it must not trigger another read.
    first_message: Option<Option<ClientJsonRpcMessage>>,
}

impl<T: Transport<RoleServer>> Transport<RoleServer> for PrefixedTransport<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        message: ServerJsonRpcMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.inner.send(message)
    }

    async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
        match self.first_message.take() {
            Some(message) => message,
            None => self.inner.receive().await,
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}
