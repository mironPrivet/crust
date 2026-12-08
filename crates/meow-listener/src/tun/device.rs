//! Packet pumps between a [`tun_rs::AsyncDevice`] and the lwIP netstack.
//!
//! [`lwip::NetStack`] is a `Stream`/`Sink` of raw IP packets (`Vec<u8>`),
//! while `tun-rs` exposes a packet-oriented `recv`/`send` pair. Two tasks
//! shuttle packets in each direction; either task exiting means the device
//! or the stack is gone, which `run()` treats as fatal for the listener.

use std::io;
use std::sync::Arc;

use lwip::{NetStack, StackEgress, StackIngress};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;

use super::direct_udp;
use super::system::{Nat, Verdict};
use super::udp::{ReplyMsg, UdpPkt};
use super::vnet;
use super::TunDevice;

/// One IP packet. UDP/TCP over IPv4/v6 tops out below 64 KiB regardless of
/// the device MTU, and a fixed buffer sidesteps MTU-change races.
const PACKET_BUF: usize = 65535;

/// Max packets drained from the TUN device per readiness wakeup.
///
/// Amortizes async wakeup overhead — especially on Windows (where each
/// `AsyncDevice::readable()` creates Win32 event handles and parks on a
/// blocking thread pool) and macOS (kqueue + utun).
const RX_BATCH_MAX: usize = 64;

/// Max egress packets drained from the netstack per wakeup in
/// [`stack_to_device`].
const TX_BATCH_MAX: usize = 64;

/// macOS `utun` 4-byte address-family packet-information header length.
#[cfg(any(test, target_os = "macos"))]
const UTUN_PI_LEN: usize = 4;

/// Network-byte-order `AF_INET` (2) header for macOS `utun`.
#[cfg(any(test, target_os = "macos"))]
const UTUN_AF_INET: [u8; UTUN_PI_LEN] = 2u32.to_be_bytes();

/// Network-byte-order `AF_INET6` header for macOS `utun` (30 on Darwin).
#[cfg(any(test, target_os = "macos"))]
const UTUN_AF_INET6: [u8; UTUN_PI_LEN] = {
    #[cfg(target_os = "macos")]
    {
        (libc::AF_INET6 as u32).to_be_bytes()
    }
    #[cfg(not(target_os = "macos"))]
    {
        30u32.to_be_bytes()
    }
};

/// Return the 4-byte macOS `utun` AF header for raw IP packet `pkt`, or `None`
/// if `pkt` is empty or does not begin with IPv4/IPv6.
#[cfg(any(test, target_os = "macos"))]
fn utun_af_header(pkt: &[u8]) -> Option<[u8; UTUN_PI_LEN]> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => Some(UTUN_AF_INET),
        Some(6) => Some(UTUN_AF_INET6),
        _ => None,
    }
}

/// What one pump task owns: its handle on the device and its half of the
/// netstack.
///
/// **Field order is load-bearing** (fields drop in declaration order): the
/// device handle must go before the stack half. Listener teardown aborts
/// the pumps and then waits for the lwIP core's `core_done`, which fires
/// once both stack halves are gone; a config reload builds the successor
/// listener right after. The last `Arc<TunDevice>` — whose drop deletes the
/// routes and closes the device — therefore has to be released *before*
/// the half that lets `core_done` fire. The other way round the old device
/// outlived `core_done` for as long as its route deletes took and the
/// successor's device create raced it: `EBUSY` on the configured name, a
/// 500 ms retry and a device renamed `meow-tun-1` (6 of 10 global-scope
/// restarts with four `/1` routes to delete, #375).
struct PumpEnd<D, H> {
    device: D,
    half: H,
}

/// UDP carried between the pumps and the flow table without lwIP
/// (`tun.stack: system`).
pub(super) struct DirectUdp {
    pub(super) incoming: mpsc::Sender<UdpPkt>,
    pub(super) replies: mpsc::Receiver<ReplyMsg>,
}

/// `nat` (`tun.stack: system`) translates TCP in place and writes it back
/// to the device; with `udp` UDP goes straight to the flow table and its
/// replies straight to the device. Everything else goes to lwIP as before.
pub(super) fn spawn_pumps(
    device: Arc<TunDevice>,
    stack: NetStack,
    nat: Option<Arc<Nat>>,
    udp: Option<DirectUdp>,
) -> (JoinHandle<io::Result<()>>, JoinHandle<io::Result<()>>) {
    let vnet = vnet_framing(&device);
    let (stack_in, stack_out) = stack.split_io();
    let (udp_in, udp_replies) = udp.map_or((None, None), |u| (Some(u.incoming), Some(u.replies)));
    let inbound = tokio::spawn(device_to_stack(
        PumpEnd {
            device: Arc::clone(&device),
            half: stack_in,
        },
        nat,
        udp_in,
        vnet,
    ));
    let outbound = tokio::spawn(stack_to_device(
        PumpEnd {
            device,
            half: stack_out,
        },
        udp_replies,
        vnet,
    ));
    (inbound, outbound)
}

/// Whether the device frames every packet with a virtio-net header
/// (`IFF_VNET_HDR`, opened with offload for the system stack).
fn vnet_framing(device: &TunDevice) -> bool {
    #[cfg(target_os = "linux")]
    {
        device.device.tcp_gso()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = device;
        false
    }
}

/// Leading framing header length stripped on inbound reads.
const fn inbound_hdr_len(vnet: bool) -> usize {
    if vnet {
        vnet::HDR_LEN
    } else if cfg!(target_os = "macos") {
        4
    } else {
        0
    }
}

/// Non-blocking fast path for sending a framed packet, falling back to async
/// `send().await` only when the device ring/socket buffer is temporarily full.
async fn send_fast(device: &tun_rs::AsyncDevice, pkt: &[u8]) -> io::Result<usize> {
    match device.try_send(pkt) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => device.send(pkt).await,
        res => res,
    }
}

/// macOS `utun` zero-copy gather write: prepends the 4-byte AF header via
/// `writev` without copying the IP payload or allocating a scratch buffer.
#[cfg(target_os = "macos")]
async fn send_utun_vectored_fast(device: &tun_rs::AsyncDevice, pkt: &[u8]) -> io::Result<()> {
    let Some(hdr) = utun_af_header(pkt) else {
        return Ok(());
    };
    let slices = [io::IoSlice::new(&hdr), io::IoSlice::new(pkt)];
    match device.try_send_vectored(&slices) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            device.send_vectored(&slices).await.map(|_| ())
        }
        Err(e) => Err(e),
    }
}

/// Enqueue one IP frame into the lwIP core, avoiding async suspension when
/// channel capacity is available.
async fn push_to_stack(ingress: &StackIngress, pkt: Vec<u8>) -> io::Result<()> {
    match ingress.try_send(pkt) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(pkt)) => ingress
            .send(pkt)
            .await
            .map_err(|e| io::Error::other(format!("netstack ingress closed: {e}"))),
        Err(TrySendError::Closed(_)) => Err(io::Error::other("netstack ingress closed")),
    }
}

/// device → stack. Drains up to [`RX_BATCH_MAX`] packets per readiness wakeup
/// via non-blocking `try_recv` so Wintun event waits and kqueue/epoll wakeups
/// are amortized across bursts.
///
/// With `nat` (`tun.stack: system`) TCP is translated in place and written
/// straight back to the device. With `vnet` every read carries a
/// virtio-net header: a translated packet goes back with its header as is
/// — a TSO/GRO aggregate stays one write — while lwIP gets plain packets,
/// segmented and checksummed ([`vnet::to_plain`]). On macOS `utun` is opened
/// with `packet_information(true)` so each read carries the 4-byte AF header
/// and we strip it by slicing `&buf[4..n]` with zero extra copy.
///
/// `end` is only ever borrowed: moving its fields out into locals would
/// give them the locals' drop order (reverse of declaration) and undo
/// [`PumpEnd`]'s ordering.
async fn device_to_stack(
    end: PumpEnd<Arc<TunDevice>, StackIngress>,
    nat: Option<Arc<Nat>>,
    udp: Option<mpsc::Sender<UdpPkt>>,
    vnet: bool,
) -> io::Result<()> {
    let hdr_len = inbound_hdr_len(vnet);
    // A virtio frame is the header plus up to 64 KiB; on macOS the 4-byte AF
    // header sits ahead of the IP packet.
    let mut buf = vec![0u8; hdr_len + PACKET_BUF + usize::from(vnet)];
    loop {
        let mut drained = 0usize;
        while drained < RX_BATCH_MAX {
            let n = match end.device.device.try_recv(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
            drained += 1;
            if n <= hdr_len {
                continue;
            }
            let partial = vnet && vnet::needs_csum(&buf[..hdr_len]);
            if let Some(nat) = &nat {
                match nat.translate(&mut buf[hdr_len..n], partial) {
                    Verdict::Write => {
                        // `send_fast` writes immediately when queue space is
                        // available and otherwise waits for space — the pause
                        // back-pressures this read loop and TCP flow control
                        // absorbs it. Only a real send failure drops the packet.
                        if let Err(e) = send_fast(&end.device.device, &buf[..n]).await {
                            tracing::debug!("tun system stack: device write failed: {e}");
                        }
                        continue;
                    }
                    Verdict::Drop => continue,
                    Verdict::Stack => {}
                }
            }
            if let Some(udp) = &udp {
                if direct_udp::is_udp(&buf[hdr_len..n]) {
                    if !vnet || vnet::is_single(&buf[..hdr_len]) {
                        deliver_udp(udp, &buf[hdr_len..n]);
                    } else {
                        for pkt in vnet::to_plain(&mut buf[..n]) {
                            deliver_udp(udp, &pkt);
                        }
                    }
                    continue;
                }
            }
            if vnet {
                for pkt in vnet::to_plain(&mut buf[..n]) {
                    push_to_stack(&end.half, pkt).await?;
                }
                continue;
            }
            push_to_stack(&end.half, buf[hdr_len..n].to_vec()).await?;
        }

        if drained < RX_BATCH_MAX {
            // The drain loop only exits early on `WouldBlock`, so the device
            // is already empty — park directly without a redundant `try_recv`.
            end.device.device.readable().await?;
        } else {
            // Keep sibling tasks (outbound pump, lwIP core) responsive under
            // sustained saturation without parking on a kernel wait.
            tokio::task::yield_now().await;
        }
    }
}

/// Hand one plain UDP packet to the flow table; a full queue drops it, as
/// a socket buffer would.
fn deliver_udp(udp: &mpsc::Sender<UdpPkt>, pkt: &[u8]) {
    if let direct_udp::Parsed::Udp(d) = direct_udp::parse(pkt) {
        let _ = udp.try_send(d);
    }
}

/// stack → device. Borrows `end` for the same reason as [`device_to_stack`].
/// Drains up to [`TX_BATCH_MAX`] egress frames per wakeup and writes each via
/// the non-blocking fast path.
///
/// With `vnet` each packet goes out behind a virtio-net header (no GSO;
/// lwIP's checksums complete, direct UDP's left to the kernel). On macOS each
/// lwIP packet goes out via `writev` with its 4-byte AF header (zero payload
/// copy). `udp` carries the flow table's replies (system stack), built into
/// packets here.
async fn stack_to_device(
    mut end: PumpEnd<Arc<TunDevice>, StackEgress>,
    mut udp: Option<mpsc::Receiver<ReplyMsg>>,
    vnet: bool,
) -> io::Result<()> {
    let mut framed = Vec::new();
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(TX_BATCH_MAX);
    let mut ip_id = 0u16;
    loop {
        let reply = async {
            match udp.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            count = end.half.recv_many(&mut batch, TX_BATCH_MAX) => {
                if count == 0 {
                    break;
                }
                for pkt in batch.drain(..) {
                    if vnet {
                        framed.clear();
                        framed.resize(vnet::HDR_LEN, 0);
                        framed.extend_from_slice(&pkt);
                        send_fast(&end.device.device, &framed).await?;
                    } else {
                        #[cfg(target_os = "macos")]
                        {
                            send_utun_vectored_fast(&end.device.device, &pkt).await?;
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            send_fast(&end.device.device, &pkt).await?;
                        }
                    }
                }
            }
            reply = reply => {
                // `(payload, src, dst)`: appear as `src`, deliver to `dst`.
                let Some(first) = reply else {
                    udp = None;
                    continue;
                };
                let mut current = Some(first);
                let mut sent = 0usize;
                while let Some((data, src, dst)) = current {
                    if direct_udp::build(&mut framed, vnet, &data, src, dst, &mut ip_id) {
                        let res = {
                            #[cfg(target_os = "macos")]
                            {
                                send_utun_vectored_fast(&end.device.device, &framed).await
                            }
                            #[cfg(not(target_os = "macos"))]
                            {
                                send_fast(&end.device.device, &framed).await.map(|_| ())
                            }
                        };
                        if let Err(e) = res {
                            tracing::debug!("tun UDP: device write failed: {e}");
                        }
                    }
                    sent += 1;
                    if sent >= TX_BATCH_MAX {
                        break;
                    }
                    current = udp.as_mut().and_then(|rx| rx.try_recv().ok());
                }
            }
        }
    }
    Err(io::Error::other("netstack egress closed"))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::PumpEnd;

    struct Recorder(&'static str, Arc<Mutex<Vec<&'static str>>>);

    impl Drop for Recorder {
        fn drop(&mut self) {
            self.1.lock().unwrap().push(self.0);
        }
    }

    /// The pump shape: an async fn that owns a `PumpEnd`, borrows its
    /// fields and is dropped (aborted) while suspended.
    async fn parked(mut end: PumpEnd<Recorder, Recorder>) {
        let _borrows = (&end.device, &mut end.half);
        std::future::pending::<()>().await;
    }

    /// Teardown ordering behind global-scope restarts (#375): an aborted
    /// pump must release the device before its stack half, so the device
    /// is closed by the time `core_done` lets a successor be built.
    #[tokio::test]
    async fn aborted_pump_releases_the_device_before_its_stack_half() {
        let order = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(parked(PumpEnd {
            device: Recorder("device", Arc::clone(&order)),
            half: Recorder("stack half", Arc::clone(&order)),
        }));
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(*order.lock().unwrap(), ["device", "stack half"]);
    }

    #[test]
    fn utun_af_header_matches_ipv4_ipv6_and_rejects_invalid() {
        use super::{utun_af_header, UTUN_AF_INET, UTUN_AF_INET6};

        assert_eq!(
            utun_af_header(&[0x45, 0x00, 0x00, 0x14]),
            Some(UTUN_AF_INET)
        );
        assert_eq!(
            utun_af_header(&[0x60, 0x00, 0x00, 0x00]),
            Some(UTUN_AF_INET6)
        );
        assert_eq!(utun_af_header(&[]), None);
        assert_eq!(utun_af_header(&[0x30, 0x00]), None);
    }
}
