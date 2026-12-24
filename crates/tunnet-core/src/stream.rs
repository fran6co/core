use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, bail};
use bytes::{BufMut, BytesMut};
use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

use crate::transport_auth::{CLOSE_NOT_MEMBER, CLOSE_NOT_MEMBER_REASON, TransportAuth};

pub const TUNNEL_STREAM_ALPN: &[u8] = b"tunnet/stream/1";

pub const PROTO_VERSION: u8 = 1;
pub const MAX_HOST_LEN: usize = 253;

pub struct StreamHeader {
    pub dst_port: u16,
    pub host: String,
}

impl StreamHeader {
    pub async fn write_to(&self, send: &mut SendStream) -> anyhow::Result<()> {
        if self.host.len() > MAX_HOST_LEN {
            bail!("host too long");
        }
        let mut buf = BytesMut::with_capacity(5 + self.host.len());
        buf.put_u8(PROTO_VERSION);
        buf.put_u16(self.dst_port);
        buf.put_u16(self.host.len() as u16);
        buf.extend_from_slice(self.host.as_bytes());
        send.write_all(&buf).await.context("write header")?;
        Ok(())
    }

    pub async fn read_from(recv: &mut RecvStream) -> anyhow::Result<Self> {
        let mut prefix = [0u8; 5];
        recv.read_exact(&mut prefix)
            .await
            .context("read header prefix")?;
        if prefix[0] != PROTO_VERSION {
            bail!("unsupported stream proto version {}", prefix[0]);
        }
        let dst_port = u16::from_be_bytes([prefix[1], prefix[2]]);
        let host_len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
        if host_len > MAX_HOST_LEN {
            bail!("host too long ({host_len})");
        }
        let mut host = vec![0u8; host_len];
        if host_len > 0 {
            recv.read_exact(&mut host).await.context("read host")?;
        }
        Ok(Self {
            dst_port,
            host: String::from_utf8(host).context("host utf8")?,
        })
    }
}

pub async fn dial_stream(
    pool: &crate::iroh_pool::ConnPool,
    peer: EndpointId,
    dst_port: u16,
    host: String,
) -> anyhow::Result<(SendStream, RecvStream)> {
    let conn = pool.get_alpn(peer, TUNNEL_STREAM_ALPN).await?;
    let (mut send, recv) = conn.open_bi().await.context("open_bi")?;
    let header = StreamHeader { dst_port, host };
    header.write_to(&mut send).await?;
    Ok((send, recv))
}

pub type StreamHandler = Arc<
    dyn Fn(AcceptedStream) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>
        + Send
        + Sync
        + 'static,
>;

pub struct AcceptedStream {
    pub peer: EndpointId,
    pub peer_hex: String,
    pub header: StreamHeader,
    pub send: SendStream,
    pub recv: RecvStream,
}

/// Handle an already-accepted connection negotiated with [`TUNNEL_STREAM_ALPN`].
/// Its streams end with it.
pub async fn serve_stream_connection(conn: Connection, handler: StreamHandler) {
    let peer = conn.remote_id();
    let peer_hex = format!("{peer}");
    let mut streams = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = conn.accept_bi() => accepted,
            Some(_) = streams.join_next() => continue,
        };
        let (send, mut recv) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                tracing::debug!(%peer_hex, ?e, "accept_bi closed");
                break;
            }
        };
        let header = match StreamHeader::read_from(&mut recv).await {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(%peer_hex, ?e, "bad stream header");
                continue;
            }
        };
        let accepted = AcceptedStream {
            peer,
            peer_hex: peer_hex.clone(),
            header,
            send,
            recv,
        };
        let h = handler.clone();
        streams.spawn(async move { h(accepted).await });
    }
}

/// [`ProtocolHandler`] for [`TUNNEL_STREAM_ALPN`]. Closes the connection of
/// whoever is not a member any more.
#[derive(Clone)]
pub struct StreamProtocolHandler {
    handler: StreamHandler,
    members: TransportAuth,
}

impl StreamProtocolHandler {
    pub fn new(handler: StreamHandler, members: TransportAuth) -> Self {
        Self { handler, members }
    }
}

impl fmt::Debug for StreamProtocolHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamProtocolHandler")
            .finish_non_exhaustive()
    }
}

impl ProtocolHandler for StreamProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let peer_hex = connection.remote_id().to_string();
        tokio::select! {
            () = self.members.removal_of(&peer_hex) => {
                connection.close(CLOSE_NOT_MEMBER.into(), CLOSE_NOT_MEMBER_REASON);
            }
            () = serve_stream_connection(connection.clone(), self.handler.clone()) => {}
        }
        Ok(())
    }
}

pub async fn splice_bidirectional<R, W>(
    mut recv: RecvStream,
    mut send: SendStream,
    mut local_read: R,
    mut local_write: W,
) -> anyhow::Result<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let up = async move {
        // local → remote
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = local_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            send.write_all(&buf[..n]).await?;
        }
        send.finish().ok();
        Ok::<_, anyhow::Error>(())
    };
    let down = async move {
        // remote → local
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match recv.read(&mut buf).await? {
                Some(n) => n,
                None => break,
            };
            local_write.write_all(&buf[..n]).await?;
        }
        local_write.shutdown().await.ok();
        Ok::<_, anyhow::Error>(())
    };
    let (a, b) = tokio::join!(up, down);
    a?;
    b?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::Endpoint;
    use iroh::endpoint::presets;
    use iroh::protocol::Router;
    use tokio::sync::mpsc;

    use super::*;
    use crate::direct::AuthCache;
    use crate::routing::RoutingTable;

    /// As one that waits for a machine on the LAN, which says nothing.
    #[tokio::test]
    async fn a_stream_does_not_outlive_the_router() {
        let (started, mut streams) = mpsc::channel(1);
        let (held, mut released) = mpsc::channel::<()>(1);
        let handler: StreamHandler = Arc::new(move |_stream| {
            let (started, held) = (started.clone(), held.clone());
            Box::pin(async move {
                let _held = held;
                started.send(()).await.unwrap();
                std::future::pending().await
            })
        });
        let node = Endpoint::bind(presets::Minimal).await.unwrap();
        let address = node.addr();
        let client = Endpoint::bind(presets::Minimal).await.unwrap();
        let auth = AuthCache::new();
        auth.insert(client.id().to_string(), uuid::Uuid::nil());
        let members = TransportAuth::direct(&auth, &RoutingTable::new());
        let handler = StreamProtocolHandler::new(handler, members);
        let router = Router::builder(node)
            .accept(TUNNEL_STREAM_ALPN, handler)
            .spawn();
        let connection = client.connect(address, TUNNEL_STREAM_ALPN).await.unwrap();
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        let header = StreamHeader {
            dst_port: 80,
            host: "machine".into(),
        };
        header.write_to(&mut send).await.unwrap();
        streams.recv().await.unwrap();

        router.shutdown().await.unwrap();
        drop(router);

        let released = tokio::time::timeout(Duration::from_secs(10), released.recv()).await;
        assert_eq!(released.expect("the stream is still served"), None);
        client.close().await;
    }
}
