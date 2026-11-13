"""Apply a named mutation set to the seat/load tree (restore with git checkout -- src)."""
import sys
def edit(p, old, new, count=1):
    p='/home/emoore/CIRISEdge-611/'+p
    s=open(p).read(); n=s.count(old); assert n==count,(p,old[:60],n); open(p,'w').write(s.replace(old,new,count))
which=sys.argv[1]
if which=='B':
    edit('src/replication/session.rs',"                    duplicate += 1;\n","")
    edit('src/replication/bridge.rs',"if plane == IndexPlane::Attestation {","if false && plane == IndexPlane::Attestation {")
    edit('src/replication/bridge.rs',"if self.holdings_index.holds(plane, &hash) != Some(true) {","if true || self.holdings_index.holds(plane, &hash) != Some(true) {")
    edit('src/replication/session.rs',"            self.role == SessionRole::Initiator\n                && self.proactive_publish","            false && self.role == SessionRole::Initiator\n                && self.proactive_publish")
    edit('src/replication/bridge.rs','"withheld_first_contact", 1)','"withheld_row", 1)')
    edit('src/replication/coordinator.rs',"        self.book_io(msg, true);\n","")
    edit('src/replication/coordinator.rs',"        if fs.done || !idle {","        if !idle {")
    edit('src/observability.rs',"        let c = peer_class_index(self.peer_class(peer));","        let c = peer_class_index(\"unknown\");")
    s=open('/home/emoore/CIRISEdge-611/src/replication/bridge.rs').read()
    old="""                crate::read_caller::scoped(
                    crate::read_caller::Site::Feed,
                    self.directory.list_attestations_since(cursor, PROBE_PAGE),
                )
                .await"""
    assert s.count(old)>=1
    s=s.replace(old,"""                self.directory.list_attestations_since(cursor, PROBE_PAGE).await""",1)
    open('/home/emoore/CIRISEdge-611/src/replication/bridge.rs','w').write(s)
elif which=='C':
    edit('src/replication/bridge.rs',"if plane == IndexPlane::Attestation {","if true || plane == IndexPlane::Attestation {")
print('applied',which)
