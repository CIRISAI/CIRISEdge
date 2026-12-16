# make live_holders' room usable by the wire's reproduction
import sys
p=sys.argv[1];s=open(p).read()
def rep(a,b,n=1):
    global s
    assert s.count(a)==n,(s.count(a),a[:80]); s=s.replace(a,b)
rep("const ROOM: GroupKind","pub(crate) const ROOM: GroupKind")
rep('''struct Key {
    signer: Arc<LocalSigner>,
    public: CompositePublicKey,
    pen: Pen,
}''','''pub(crate) struct Key {
    pub(crate) signer: Arc<LocalSigner>,
    public: CompositePublicKey,
    pub(crate) pen: Pen,
}''')
rep("    async fn new(seed: u8)","    pub(crate) async fn new(seed: u8)")
rep("    fn speaking_as(","    pub(crate) fn speaking_as(")
rep("    async fn sign(","    pub(crate) async fn sign(")
rep("fn row(st: &[u8])","pub(crate) fn row(st: &[u8])")
rep('''async fn keep(store: &Engine, what: &str, sts: &[&Vec<u8>]) {
    for st in sts {
''','''async fn keep(store: &Engine, kept: &mut Vec<Vec<u8>>, what: &str, sts: &[&Vec<u8>]) {
    for st in sts {
        kept.push((*st).clone());
''')
rep('''struct Room {
    store: Engine,
    group: String,
    ra: Key,
    rk: Key,
    na: Key,
    np: Key,
    nb: Key,
''','''pub(crate) struct Room {
    store: Engine,
    /// Every statement the room is made of, in the order it was kept.
    pub(crate) statements: Vec<Vec<u8>>,
    pub(crate) group: String,
    pub(crate) ra: Key,
    pub(crate) rk: Key,
    pub(crate) na: Key,
    pub(crate) np: Key,
    pub(crate) nb: Key,
    /// The roster head a content row of the room names.
    pub(crate) head: RowId,
''')
rep('''    first_head: RowId,
    second_head: RowId,
    file: RowId,
''','''    pub(crate) first_head: RowId,
    pub(crate) second_head: RowId,
    file: RowId,
''')
rep("    async fn new(s: u8) -> Self {\n        let store_key","    pub(crate) async fn new(s: u8) -> Self {\n        let mut kept = Vec::new();\n        let store_key")
rep("keep(&store, ","keep(&store, &mut kept, ",s.count("keep(&store, "))
rep('''        keep(
            &store,
            "the room",''','''        keep(
            &store,
            &mut kept,
            "the room",''')
rep('''            .expect("a store");
''','''            .expect("a store");
''')
rep('''            store,
            group,
            ra,''','''            store,
            statements: kept,
            group,
            head: row(&seated),
            ra,''')
rep('''    pub(crate) rk: Key,
''','''    pub(crate) rk: Key,
    /// Bob's room key, the first key of his voice, and its head.
    pub(crate) rb: Key,
    pub(crate) bob_head: RowId,
''')
rep('''            ra,
            rk,
            na,''','''            ra,
            rk,
            rb,
            bob_head,
            na,''')
open(p,'w').write(s)
