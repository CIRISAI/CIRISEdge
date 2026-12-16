//! Node-level witness of a graceful stop: every link the node holds is
//! closed on the wire before the stop returns, so the far end is told.
//! Through `Mesh::start` on `MemNet` and `MemStore`.
//!
//! A child of `node::tests`; uses its helpers (`spec`, `config`, `learn`,
//! `eventually_dumping`).

use super::*;

/// A [`MemLink`] whose close yields once before it reaches the wire, as the
/// Reticulum layer's does (`rns.rs` `close` forgets the link, then awaits the
/// node's `close_link`): a close that is dropped at that await never tells
/// the far end.
struct YieldingClose(Arc<MemLink>);

#[async_trait]
impl LinkLayer for YieldingClose {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        self.0.dial(to).await
    }
    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        self.0.dial_with_identity(to, keys).await
    }
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        self.0.send(link, bytes).await
    }
    async fn close(&self, link: LinkHandle) {
        tokio::task::yield_now().await;
        self.0.close(link).await;
    }
    fn part_size(&self, link: LinkHandle) -> usize {
        self.0.part_size(link)
    }
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.0.announce(app_data).await
    }
    fn own_destination(&self) -> [u8; 16] {
        self.0.own_destination()
    }
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        self.0.take_events()
    }
    fn destination_for(&self, keys: &PeerKeys) -> Option<Destination> {
        self.0.destination_for(keys)
    }
}

/// Would catch a stop that drops its link tasks before their close reaches
/// the wire: B stops gracefully while A holds the one link between them; A
/// must be told (its link closes, its table holds no link end), with no dial
/// and no timer involved.
#[tokio::test]
async fn node_a_graceful_stop_closes_its_links_on_the_wire_before_it_returns() {
    let net = MemNet::new(99);
    let (a, b) = (spec(&net, "a", 0x11), spec(&net, "b", 0xb2));
    learn(&a, &b);
    learn(&b, &a);
    let ma = Mesh::start(config(&a, a.layer.clone(), vec![b.dest]))
        .await
        .unwrap();
    let mb = Mesh::start(config(&b, Arc::new(YieldingClose(b.layer.clone())), vec![]))
        .await
        .unwrap();
    eventually_dumping(
        "the link is attributed at both ends",
        &[&ma, &mb],
        &[&a, &b],
        || async { ma.knows_peer(&b.me) && mb.knows_peer(&a.me) },
    )
    .await;
    mb.shutdown(Duration::from_secs(2)).await;
    // The stop has returned: the close is on the wire, so B holds no link end.
    assert_eq!(net.link_ends(b.dest), 0, "B's stop left a link open");
    eventually_dumping("A is told the link closed", &[&ma], &[&a], || async {
        ma.attributed_links(&b.me).is_empty() && net.link_ends(a.dest) == 0
    })
    .await;
    ma.shutdown(Duration::from_secs(2)).await;
}
