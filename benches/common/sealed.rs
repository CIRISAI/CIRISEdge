//! Both ends of one keyed link, from a real handshake (phase 0 only).

use std::sync::Arc;

use ciris_edge::mesh::handshake::{
    InitiatorHandshake, InitiatorStep, LinkId, ResponderHandshake, ResponderStep, Role, SoftStatic,
    StaticDecap,
};
use ciris_edge::mesh::seal::LinkSeal;
use rand::rngs::StdRng;
use rand::SeedableRng;

const IID: &str = "bench-initiator";
const RID: &str = "bench-responder";

/// `(initiator, responder)` seals over a fresh handshake. Deterministic: the
/// statics and the rng are fixed seeds.
pub fn sealed_pair() -> (LinkSeal, LinkSeal) {
    let link = LinkId([3; 16]);
    let resp: Arc<dyn StaticDecap> = Arc::new(SoftStatic::from_seed(&[1; 32]));
    let init = Arc::new(SoftStatic::from_seed(&[2; 32]));
    let mut rng = StdRng::seed_from_u64(11);
    let (mut ih, parts) =
        InitiatorHandshake::start(link, IID, RID, &resp.public(), Some(init), 402, &mut rng)
            .expect("initiator start");
    let ResponderStep::Answer {
        parts_to_send,
        keys: rk0,
        ..
    } = ResponderHandshake::accept(link, RID, &resp, |_, _| None, &parts, 402, &mut rng)
        .expect("responder accept")
    else {
        panic!("answer expected");
    };
    let mut ik0 = None;
    for p in &parts_to_send {
        if let InitiatorStep::Keyed { keys, .. } = ih.on_parts(p).expect("initiator parts") {
            ik0 = Some(keys);
        }
    }
    (
        LinkSeal::new(&ik0.expect("keyed"), Role::Initiator, link),
        LinkSeal::new(&rk0, Role::Responder, link),
    )
}
