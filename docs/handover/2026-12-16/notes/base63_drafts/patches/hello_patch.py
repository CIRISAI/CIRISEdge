# hello_patch.py <root> test|fix : last of the series. Hello rows of an attributed link wake the node, limited for the whole node.
import sys
R=sys.argv[1]+'/src/'
def patch(p,reps):
    s=open(R+p).read()
    for a,b in reps:
        assert s.count(a)==1,(p,s.count(a),a[:90]); s=s.replace(a,b)
    open(R+p,'w').write(s)
if sys.argv[2]=='fix':
    patch('mesh/peer.rs',[
    ('''        anchors: None,
        pacing: None,
''','''        anchors: None,
        hello_wrote: None,
        pacing: None,
'''),
    ('''    pub anchors: Option<AnchorSink>,
    /// The pacer''','''    pub anchors: Option<AnchorSink>,
    /// Told when a link is attributed whose hello put a row in the store that
    /// it did not hold. `None`: nobody is told.
    pub hello_wrote: Option<HelloSink>,
    /// The pacer'''),
    ('''pub struct AnchorSink(pub Arc<super::wire::anchor::CodeAnchors>);
''','''pub struct AnchorSink(pub Arc<super::wire::anchor::CodeAnchors>);

/// Where a link says that its peer's hello brought new rows. A permit, not a
/// count: many links that say so before it is read are one.
#[derive(Clone, Debug)]
pub struct HelloSink(pub Arc<tokio::sync::Notify>);
'''),
    ('''        anchors,
''','''        anchors,
        hello_wrote,
'''),
    ('''                    anchors: anchors.clone(),
''','''                    anchors: anchors.clone(),
                    hello_wrote: hello_wrote.clone(),
                    hello_new: false,
'''),
    ('''    anchors: Option<AnchorSink>,
''','''    anchors: Option<AnchorSink>,
    hello_wrote: Option<HelloSink>,
    /// The hello put a row in the store that nobody was told of yet.
    hello_new: bool,
'''),
    ('''                        let answer = self.ask(q).await;
''','''                        let answer = self.ask(q).await;
                        if let StoreAnswer::Applied { tokens } = &answer {
                            self.hello_new |= tokens.contains(&"mesh_peer_apply_admitted");
                        }
'''),
    ('''            V::NotCodeDial | V::Proceed { .. } | V::Settled { .. } | V::NoOwnerCheck => {
                CodeGate::Feed
            }
''','''            V::Proceed { .. } => {
                // The code's node: its key record and route are in the store.
                self.hello_new = true;
                CodeGate::Feed
            }
            V::NotCodeDial | V::Settled { .. } | V::NoOwnerCheck => CodeGate::Feed,
'''),
    ('''    fn publish_state(&self) {
''','''    fn publish_state(&mut self) {
        // A stranger who proves no key wakes nobody; the node bounds the rest.
        if self.hello_new && matches!(self.session.state(), LinkState::Attributed { .. }) {
            self.hello_new = false;
            if let Some(h) = &self.hello_wrote {
                h.0.notify_one();
            }
        }
'''),
    ])
    t=open(R+'mesh/peer/tests.rs').read()
    import re
    t,n=re.subn(r'(?m)^( +)anchors: None,\n',lambda m:m.group(0)+m.group(1)+'hello_wrote: None,\n',t)
    assert n==2,n
    open(R+'mesh/peer/tests.rs','w').write(t)
    patch('mesh/node.rs',[
    ('''                anchors: Some(super::peer::AnchorSink(Arc::clone(&sh.anchors))),
''','''                anchors: Some(super::peer::AnchorSink(Arc::clone(&sh.anchors))),
                hello_wrote: Some(super::peer::HelloSink(Arc::clone(&hello_wrote))),
'''),
    ('''        // The link bring-up loop.
        {
''','''        let hello_wrote = Arc::new(tokio::sync::Notify::new());

        // The link bring-up loop.
        {
'''),
    ('''        // Admitted rows wake every peer session.
''','''        // The rows first contacts brought: one wake for all links, at most once
        // per `HELLO_TELL_GAP`. A link that says so inside the gap leaves a
        // permit, so the last one is always told of.
        {
            let sh2 = Arc::clone(&sh);
            let mut sd = shutdown_rx.clone();
            sh.spawn(async move {
                loop {
                    tokio::select! {
                        () = hello_wrote.notified() => sh2.admitted.bump(),
                        () = wait_true(&mut sd) => return,
                    }
                    tokio::select! {
                        () = tokio::time::sleep(HELLO_TELL_GAP) => {}
                        () = wait_true(&mut sd) => return,
                    }
                }
            });
        }
        // Admitted rows wake every peer session.
'''),
    ('''const ACCORD_TELL: Duration = Duration::from_millis(250);
''','''const ACCORD_TELL: Duration = Duration::from_millis(250);
/// The least time between two wakes for the rows first contacts bring, for the
/// whole node. Keys cost nothing to make, and each one gets a link attributed:
/// without this a stranger would choose how often every session reads.
const HELLO_TELL_GAP: Duration = Duration::from_secs(3);
'''),
    ])
else:
    patch('mesh/node/tests.rs',[('''/// Would catch a feed that guesses what a refusal is from a token's spelling:
''','''/// A hundred strangers with fresh keys in ten seconds, each attributed, wake
/// the node a handful of times, and the last is told of too. Catches a wake
/// per first contact, which a stranger can make at will.
#[tokio::test]
async fn node_a_hundred_first_contacts_wake_the_node_a_handful_of_times() {
    const NAMES: usize = 100;
    let net = MemNet::new(54);
    let hub = spec(&net, "hub", 0x01);
    let mh = start(&hub, vec![]).await;
    let before = mh.change_count();
    let mut strangers = Vec::with_capacity(NAMES);
    let t0 = tokio::time::Instant::now();
    for i in 0..NAMES {
        let name: &'static str = Box::leak(format!("stranger-{i}").into_boxed_str());
        let s = spec(&net, name, 0x10 + u8::try_from(i).unwrap());
        learn(&s, &hub);
        learn(&hub, &s);
        let m = start(&s, vec![hub.dest]).await;
        strangers.push((s, m));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for (s, _) in &strangers {
        eventually("the stranger is attributed", || async {
            mh.knows_peer(&s.me)
        })
        .await;
        assert!(holds(&hub, format!("key:{}", s.name).as_bytes()).await);
    }
    let took = t0.elapsed();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let wakes = mh.change_count() - before;
    // One at once, one per gap, one after the last.
    let most = took.as_secs() / 3 + 2;
    assert!(
        (1..=most).contains(&wakes),
        "{wakes} wakes for {NAMES} first contacts in {took:?}"
    );
    let end = mh.change_count();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(mh.change_count(), end, "silence");
    for (_, m) in strangers {
        m.shutdown(Duration::from_secs(2)).await;
    }
    mh.shutdown(Duration::from_secs(2)).await;
}

/// A's first contact with the hub is offered to C, which the hub already
/// knows, within seconds: the replication timers are the ones a node runs
/// with, so nothing else would offer it for 30 s.
#[tokio::test]
async fn node_a_first_contacts_key_record_is_offered_to_another_peer_in_seconds() {
    let net = MemNet::new(55);
    let hub = spec(&net, "hub", 0x01);
    let a = spec(&net, "a", 0xa5);
    let c = spec(&net, "c", 0xc5);
    for (x, y) in [(&hub, &a), (&a, &hub), (&hub, &c), (&c, &hub)] {
        learn(x, y);
    }
    let slow = |s: &Spec, prefer| {
        let mut cfg = config(s, s.layer.clone(), prefer);
        cfg.driver.replicate.readvertise_ms = 30_000;
        cfg.driver.replicate.readvertise_max_ms = 600_000;
        cfg
    };
    let mh = Mesh::start(slow(&hub, vec![])).await.unwrap();
    let mc = Mesh::start(slow(&c, vec![hub.dest])).await.unwrap();
    eventually("c is attributed", || async { mh.knows_peer(&c.me) }).await;
    // The sessions have said all they hold: what follows is news.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let ma = Mesh::start(slow(&a, vec![hub.dest])).await.unwrap();
    eventually("a is attributed", || async { mh.knows_peer(&a.me) }).await;
    let t0 = tokio::time::Instant::now();
    while !holds(&c, b"key:a").await {
        assert!(
            t0.elapsed() < Duration::from_secs(8),
            "C was not offered A's key record: {:?}",
            mh.metrics_totals()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for m in [ma, mc, mh] {
        m.shutdown(Duration::from_secs(2)).await;
    }
}

/// Would catch a feed that guesses what a refusal is from a token's spelling:
''')])
