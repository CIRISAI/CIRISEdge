import sys
p=sys.argv[1];s=open(p).read()
def rep(a,b,n=1):
    global s
    assert s.count(a)==n,(s.count(a),a[:80]); s=s.replace(a,b)
rep("""fn connect(
    x: &Node,
    y: &Node,
    (hx, hy): (u64, u64),
    stop: &Arc<AtomicBool>,
) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
""","""fn connect(
    x: &Node,
    y: &Node,
    handles: (u64, u64),
    stop: &Arc<AtomicBool>,
) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    connect_told(x, y, handles, stop, Arc::new(|_, _, _| true))
}

/// Is told each blob frame a pump carries (from whom, to whom, the frame) and
/// says whether it arrives.
type Told = Arc<dyn Fn(&PeerRef, &PeerRef, &BlobFrame) -> bool + Send + Sync>;

/// [`connect`] whose frames are told to `told` as they cross.
fn connect_told(
    x: &Node,
    y: &Node,
    (hx, hy): (u64, u64),
    stop: &Arc<AtomicBool>,
    told: Told,
) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (px, py) = (x.peer.clone(), y.peer.clone());
""")
i=s.index("fn connect_told(");j=s.index("\n}\n",i);body=s[i:j]
assert body.count("n.fetch_add(1, Ordering::Relaxed);")==2
k="r.to.on_frame(r.to_link, Some(r.from_peer.clone()), bf);"
assert body.count(k)==2
body=body.replace(k,"let to = if r.from_peer == px { &py } else { &px };\nif told(&r.from_peer, to, &bf) {\n"+k+"\n}")
s=s[:i]+body+s[j:]
open(p,"w").write(s)
