import sys
p = sys.argv[1]
s = open(p).read()

def rep(old, new, count=1):
    global s
    n = s.count(old)
    assert n == count, (n, old[:160])
    s = s.replace(old, new)

rep('''/// How long a publisher's link may take to name its stream.
const HELLO_BUDGET: Duration = Duration::from_secs(10);''',
'''/// How long a publisher's link may take to name its stream.
const HELLO_BUDGET: Duration = Duration::from_secs(10);
/// 45.4 — a member that dials this node proves its call address stands NOW,
/// so this node's own dial to it, if it has been in flight at least this
/// long, may be stuck on the no-path establish timeout from before the
/// address stood (5 s at an early joiner's setup) and a second dial races
/// it. A dial younger than this is not stuck: on a path that stands, a link,
/// its transit KEX and the hello take well under a second (about 100 ms on
/// loopback, a few hundred on a phone's cellular uplink). Racing it only
/// loses: the loser's link and its PQC transit KEX are wasted, it closes with
/// no hello, and the member reads "the link named no stream" (the iOS QA
/// run on v45.3.1, two members joining together).
const RACE_AFTER_IN_FLIGHT: Duration = Duration::from_secs(1);''')

rep('''    racing_dial: StdMutex<std::collections::HashSet<String>>,
    /// ALM C3 — must-arrive frames''',
'''    racing_dial: StdMutex<std::collections::HashSet<String>>,
    /// 45.4 — when each leg dial in flight began ([`RACE_AFTER_IN_FLIGHT`]).
    dial_started: StdMutex<HashMap<String, Instant>>,
    /// ALM C3 — must-arrive frames''')
rep('''            racing_dial: StdMutex::new(std::collections::HashSet::new()),
            c3_pending''',
'''            racing_dial: StdMutex::new(std::collections::HashSet::new()),
            dial_started: StdMutex::new(HashMap::new()),
            c3_pending''')

rep('''                // The member dialled this node: its address stands NOW, and
                // the dial in flight may sit out the whole no-path establish
                // timeout from before it did (5 s at every early joiner's
                // setup). A second dial races it; the loser closes its link.
                if (why == RACE_ON_INBOUND || why == RACE_ON_ROLL)
                    && Shared::lock(&shared.racing_dial).insert(peer.clone())
                {''',
'''                // The member dialled this node: its address stands NOW, and
                // the dial in flight may sit out the whole no-path establish
                // timeout from before it did (5 s at every early joiner's
                // setup). A second dial races it; the loser closes its link.
                // Not a young dial, which is not stuck (`RACE_AFTER_IN_FLIGHT`);
                // a roll races whatever the age: the dial in flight was aimed
                // at the previous epoch's address.
                let young = why == RACE_ON_INBOUND
                    && Shared::lock(&shared.dial_started)
                        .get(&peer)
                        .is_some_and(|at| now.saturating_duration_since(*at) < RACE_AFTER_IN_FLIGHT);
                if young {
                    shared.count(crate::observability::AV_LEG_RACE_SKIPPED_YOUNG);
                }
                if (why == RACE_ON_INBOUND || why == RACE_ON_ROLL)
                    && !young
                    && Shared::lock(&shared.racing_dial).insert(peer.clone())
                {''')

rep('''            dialling.insert(m.clone(), now + Duration::from_hours(1));
            in_flight += 1;
        }
        let s = Arc::clone(shared);
        tokio::spawn(async move {
            let ok = dial_leg(&s, &m).await;
            let mut dialling = Shared::lock(&s.dialling);''',
'''            dialling.insert(m.clone(), now + Duration::from_hours(1));
            Shared::lock(&shared.dial_started).insert(m.clone(), now);
            in_flight += 1;
        }
        let s = Arc::clone(shared);
        tokio::spawn(async move {
            let ok = dial_leg(&s, &m).await;
            Shared::lock(&s.dial_started).remove(&m);
            let mut dialling = Shared::lock(&s.dialling);''')

rep('''async fn dial_leg(shared: &Arc<Shared>, member: &str) -> bool {
    let Some(address) =''',
'''async fn dial_leg(shared: &Arc<Shared>, member: &str) -> bool {
    // A leg another dial stood up meanwhile (a race, or the dial this one
    // raced) needs no link: opening one costs a link setup and a transit KEX
    // and ends in a teardown with no hello.
    if Shared::lock(&shared.out_legs).contains_key(member) {
        return true;
    }
    let Some(address) =''')

open(p, 'w').write(s)
print("ok")
