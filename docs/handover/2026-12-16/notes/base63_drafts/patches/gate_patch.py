import sys
p=sys.argv[1];s=open(p).read()
def rep(a,b,n=1):
    global s
    assert s.count(a)==n,(s.count(a),a[:80]); s=s.replace(a,b)
rep("use ciris_persist::ask::blobs::own_receipt;","use ciris_persist::ask::blobs::{may_receive_blob, own_receipt};")
rep("use ciris_persist::signing::","use ciris_persist::present::k5::{copy, planes};\nuse ciris_persist::signing::")
rep('''    second_head: RowId,
    file: RowId,
}''','''    second_head: RowId,
    file: RowId,
    digest: [u8; 32],
}''')
rep('''            file,
        }''','''            file,
            digest: Sha256::digest([s; 64]).into(),
        }''')
rep('''    /// The nodes that hold a copy, by both''','''    /// The gate's word when Bob's node is to take the file's bytes from
    /// `from`.
    async fn taken_from(&self, from: &Key) -> String {
        let link = copy::LinkFacts {
            attributed: Some(from.pen.iss.clone()),
            key_matches_row: true,
            announced: false,
            shaping: planes::LinkShaping::None,
            wants: copy::Want::Bytes,
            whole_size: Some(20_000),
        };
        let dir = self.store.federation_directory();
        let (me, from) = (&self.nb.pen.iss, &from.pen.iss);
        let verdict = may_receive_blob(dir.as_ref(), me, from, &self.digest, &link).await;
        verdict.expect("the gate answers").word().to_owned()
    }

    /// The nodes that hold a copy, by both''')
s=s.rstrip('\n')+'''

/// The gate before a pull, where only the second device confirmed: its node
/// has the file, the first does not. Would catch a holder that nobody may take
/// the file from.
#[tokio::test(flavor = "multi_thread")]
async fn holders_the_gate_takes_the_file_from_the_second_device_that_confirmed() {
    let r = Box::pin(Room::new(0x50)).await;
    r.receipt(&r.rk, &r.second_head).await;
    let words = (r.taken_from(&r.na).await, r.taken_from(&r.np).await);
    println!("the second device confirmed: first {}, second {}", words.0, words.1);
    assert_eq!(words, ("sender_no_receipt".to_owned(), "go".to_owned()));
}

/// The same where only the first device confirmed. Would catch a node the file
/// is asked of because the person's other device has it.
#[tokio::test(flavor = "multi_thread")]
async fn holders_the_gate_takes_the_file_from_the_first_device_that_confirmed() {
    let r = Box::pin(Room::new(0x60)).await;
    r.receipt(&r.ra, &r.first_head).await;
    let words = (r.taken_from(&r.na).await, r.taken_from(&r.np).await);
    println!("the first device confirmed: first {}, second {}", words.0, words.1);
    assert_eq!(words, ("go".to_owned(), "sender_no_receipt".to_owned()));
}
'''
open(p,'w').write(s)
