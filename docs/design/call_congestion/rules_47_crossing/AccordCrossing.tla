--------------------------- MODULE AccordCrossing ---------------------------
(***************************************************************************)
(* Two nodes dial each other: two links.  S is the survivor, L the loser.  *)
(* The model follows ONE direction: the sender B's accord set travelling to *)
(* the receiver A, on both links.  The other direction is the mirror image  *)
(* (same code at both nodes).  Per link the model has B's end (link task,   *)
(* accord send, session output, pacer) and A's end (inbound routing,        *)
(* replication channel, session window).  A's own output that B's code      *)
(* reacts to (A's Have -> B's Want; A's Want -> B serves rows) is kept.     *)
(*                                                                         *)
(*  node.rs  link_task     register LinkInfo, compute accord_deferred,     *)
(*                         send_accord_first at keying when not deferred   *)
(*  node.rs  on_state      at attribution ask the dial policy for a        *)
(*                         verdict; the verdict task drops the receiver    *)
(*                         (close) or, keep and still alive, sends the     *)
(*                         deferred accord set and starts the session      *)
(*  peer.rs  send_frame    pacer split: Control at once, Bulk queued and   *)
(*                         released asynchronously (pace_recv); the first  *)
(*                         Have/Want/Miss is held while bulk is queued     *)
(*                         (held_first, bulk_queued, bulk_pending)         *)
(*  node.rs  route_other   an attributed end feeds the link's repl channel *)
(*                         (lost when its receiver is gone); an            *)
(*                         unattributed end feeds the accord intake        *)
(*  replicate.rs           LinkUp opens the accord window; a peer          *)
(*                         Have/Want/Miss closes it; a row not wanted and  *)
(*                         not recent is an accord row in-window, else     *)
(*                         unsolicited and dropped                         *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Mutual,          \* both ends attributed at keying (the in-memory test: know/know)
    Paced,           \* the per-link frame pacer is on (Mesh::start turns it on)
    Fix,             \* the bulk_pending counter (uncommitted edit in peer.rs)
    IdleClear,       \* bulk_pending cleared after 2 idle ticks (same edit)
    FeedHoldsAccord, \* the sender's store holds its accord rows as feed rows (real store)
    HasObject,       \* the first accord item is an object frame (real store: the bundle)
    SessionMayStop,  \* the receiver's session may end in its LinkUp handling
    LoserMayKeep,    \* a loser verdict may be keep (measured: b kept L3)
    RuleS1,          \* receiver: the accord window closes only on its bounds
    RuleS2,          \* sender: the session sends the accord set as its first output
    WithBWant        \* B's session Wants a0 after A's Have (FALSE: a smaller space;
                     \* B's own Have already closes A's window, so no closer is lost)

Links == {"S", "L"}
OtherLink(l) == IF l = "S" THEN "L" ELSE "S"

BACC == << "b1", "b2" >>
BAccSet == {"b1", "b2"}
BORD == "b0"
AORD == "a0"

RowF(r, a) == [k |-> "row", r |-> r, s |-> {}, acc |-> a]
ObjF(r)    == [k |-> "obj", r |-> r, s |-> {}, acc |-> TRUE]
HaveF(s)   == [k |-> "have", r |-> "", s |-> s, acc |-> FALSE]
WantF(s)   == [k |-> "want", r |-> "", s |-> s, acc |-> FALSE]
NoF        == [k |-> "none", r |-> "", s |-> {}, acc |-> FALSE]
IsCtl(f) == f.k \in {"have", "want"}

AccordFrames ==
    << IF HasObject THEN ObjF(BACC[1]) ELSE RowF(BACC[1], TRUE), RowF(BACC[2], TRUE) >>

\* The pacer is modelled on the survivor; the loser's link task sends in order
\* (its frames matter only as frames that are lost with it, or taken by intake).
PacedOn(l) == Paced /\ l = "S"

VARIABLES
    alive,
    \* sender B, per link
    breg, battr, bdef, bverd, bvdone, bsess, bwanted, breadv, outq, bstore,
    pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba,
    \* receiver A, per link
    areg, aattr, averd, avdone, asess, win, opened, awanted, recent,
    chan, chanOpen, awire, astore,
    \* observations
    unsolS, fedAcc, accMoved

vars == << alive, breg, battr, bdef, bverd, bvdone, bsess, bwanted, breadv, outq, bstore,
           pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba,
           areg, aattr, averd, avdone, asess, win, opened, awanted, recent,
           chan, chanOpen, awire, astore, unsolS, fedAcc, accMoved >>

F(v) == [l \in Links |-> v]

Init ==
    /\ alive = F(TRUE)
    /\ breg = F(FALSE) /\ battr = F(FALSE) /\ bdef = F(FALSE)
    /\ bverd = F("none") /\ bvdone = F(FALSE) /\ bsess = F("none") /\ bwanted = F(FALSE)
    /\ breadv = F(FALSE)
    /\ outq = F(<< >>)
    /\ bstore = {BORD} \cup (IF FeedHoldsAccord THEN BAccSet ELSE {})
    /\ pq = F(<< >>) /\ bq = F(<< >>) /\ pending = F(0) /\ idle = F(0)
    /\ held = F(NoF) /\ hold = F(FALSE) /\ paceOpen = F(FALSE)
    /\ wire = F(<< >>) /\ ctlOn = F(FALSE) /\ nba = F(FALSE)
    /\ areg = F(FALSE) /\ aattr = F(FALSE) /\ averd = F("none") /\ avdone = F(FALSE)
    /\ asess = F("none") /\ win = F(FALSE) /\ opened = F(FALSE)
    /\ awanted = F({}) /\ recent = F({})
    /\ chan = F(<< >>) /\ chanOpen = F(TRUE) /\ awire = F(<< >>)
    /\ astore = {AORD}
    /\ unsolS = {} /\ fedAcc = F(FALSE) /\ accMoved = F(FALSE)

BVars == << breg, battr, bdef, bverd, bvdone, bsess, bwanted, breadv, outq, bstore,
            pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba >>
AVars == << areg, aattr, averd, avdone, asess, win, opened, awanted, recent,
            chan, chanOpen, awire, astore >>
OVars == << unsolS, fedAcc, accMoved >>

\* Put frames on B's wire of link l (peer.rs send_checked); record a
\* Have/Want on the wire before one of B's accord frames (NothingBeforeAccord).
PutWire(l, fs) ==
    /\ wire' = [wire EXCEPT ![l] = @ \o fs]
    /\ LET ctlAt == {i \in 1..Len(fs) : IsCtl(fs[i])}
           accAt == {i \in 1..Len(fs) : fs[i].acc}
       IN /\ nba' = [nba EXCEPT ![l] = @ \/ (accAt # {} /\ (ctlOn[l] \/ \E i \in ctlAt, j \in accAt : i < j))]
          /\ ctlOn' = [ctlOn EXCEPT ![l] = @ \/ ctlAt # {}]

-----------------------------------------------------------------------------
(* ---------------------------- sender B ---------------------------------- *)

(* node.rs:1822-1858 link_task: the LinkInfo is inserted, then             *)
(* accord_deferred = keyed_peer.is_some() && another link to the same      *)
(* destination is present.  destination is Some at both ends (dialler: the *)
(* dialled hash; responder: the link-open frame, peer.rs:1035).  keyed_peer *)
(* is Some iff the end was attributed at keying (Mutual: dialler           *)
(* peer.rs:1128-1132, responder peer.rs:1170-1178).                        *)
BRegister(l) ==
    /\ ~breg[l] /\ alive[l]
    /\ LET def == Mutual /\ breg[OtherLink(l)] /\ alive[OtherLink(l)]
       IN /\ breg' = [breg EXCEPT ![l] = TRUE]
          /\ bdef' = [bdef EXCEPT ![l] = def]
          /\ battr' = [battr EXCEPT ![l] = Mutual]
          /\ outq' = [outq EXCEPT ![l] = IF def \/ RuleS2 THEN @ ELSE @ \o AccordFrames]
    /\ UNCHANGED << alive, bverd, bvdone, bsess, breadv, bwanted, bstore, pq, bq, pending, idle,
                    held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

(* First contact: attributed later (responder: hello applied; dialler:     *)
(* promotion), node.rs:1873 on_state.                                       *)
BAttribute(l) ==
    /\ breg[l] /\ ~battr[l] /\ alive[l]
    /\ battr' = [battr EXCEPT ![l] = TRUE]
    /\ UNCHANGED << alive, breg, bdef, bverd, bvdone, bsess, breadv, bwanted, outq, bstore,
                    pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

VerdictSet(l) == IF l = "S" THEN {"keep"} ELSE IF LoserMayKeep THEN {"keep", "close"} ELSE {"close"}

BVerdict(l) ==
    /\ battr[l] /\ bverd[l] = "none"
    /\ \E v \in VerdictSet(l) : bverd' = [bverd EXCEPT ![l] = v]
    /\ UNCHANGED << alive, breg, battr, bdef, bvdone, bsess, breadv, bwanted, outq, bstore,
                    pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

(* node.rs:1914-1955 verdict task, keep and alive: send_accord_first if     *)
(* deferred (1940), release, start_replication (1950); driver.rs:597 the     *)
(* session handles LinkUp first and queues its Have (its feed), sent by the  *)
(* biased select before any frame is read (614-625).                         *)
BVerdictTask(l) ==
    /\ bverd[l] # "none" /\ ~bvdone[l]
    /\ bvdone' = [bvdone EXCEPT ![l] = TRUE]
    /\ IF bverd[l] = "keep" /\ alive[l]
       THEN /\ bsess' = [bsess EXCEPT ![l] = "run"]
            /\ outq' = [outq EXCEPT ![l] =
                   @ \o (IF bdef[l] \/ RuleS2 THEN AccordFrames ELSE << >>) \o << HaveF(bstore) >>]
       ELSE UNCHANGED << bsess, outq >>
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bwanted, breadv, bstore,
                    pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

(* B's session reads A's Have (A's feed holds a0, B lacks it) and Wants.    *)
BWant(l) ==
    /\ WithBWant /\ alive[l] /\ bsess[l] = "run" /\ asess[l] = "run" /\ ~bwanted[l]
    /\ bwanted' = [bwanted EXCEPT ![l] = TRUE]
    /\ outq' = [outq EXCEPT ![l] = Append(@, WantF({AORD}))]
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bvdone, bsess, breadv, bstore,
                    pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

(* replicate.rs:908-909 readv_due: B's session advertises its feed again,  *)
(* periodically.  Abstracted as ONE re-advertisement that lands once A's     *)
(* session on the link runs (an earlier one is refused or overtaken and a    *)
(* later one comes), so a Have that names B's rows always reaches A at last. *)
BReadvertise(l) ==
    /\ alive[l] /\ bsess[l] = "run" /\ ~breadv[l] /\ asess[l] = "run"
    /\ breadv' = [breadv EXCEPT ![l] = TRUE]
    /\ outq' = [outq EXCEPT ![l] = Append(@, HaveF(bstore))]
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bvdone, bsess, bwanted, bstore,
                    pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

(* B's session reads A's Want and serves the rows it holds, as Row frames.  *)
BServe(l) ==
    /\ alive[l] /\ bsess[l] = "run" /\ awire[l] # << >>
    /\ LET w == Head(awire[l])
           served == w \cap bstore
           rows == CHOOSE s \in [1..Cardinality(served) -> served] :
                       \A i, j \in DOMAIN s : i < j => s[i] # s[j]
       IN /\ awire' = [awire EXCEPT ![l] = Tail(@)]
          /\ outq' = [outq EXCEPT ![l] = @ \o [i \in 1..Cardinality(served) |-> RowF(rows[i], FALSE)]]
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bvdone, bsess, breadv, bwanted, bstore,
                    pq, bq, pending, idle, held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED << areg, aattr, averd, avdone, asess, win, opened, awanted, recent,
                    chan, chanOpen, astore >>
    /\ UNCHANGED OVars

(* peer.rs:2431 recv_out (disabled while pace_hold) -> send_frame 2556.     *)
(* Paced (2581-2606): the first Have/Want/Miss is held while bulk is queued *)
(* (or, with Fix, bulk_pending > 0); Control otherwise goes at once         *)
(* (pace.rs:272 offer: Control -> Send); Bulk is queued (offer -> None) and *)
(* counted pending (Fix, 2649-2653).                                        *)
TakeOut(l) ==
    /\ alive[l] /\ breg[l] /\ outq[l] # << >> /\ ~hold[l]
    /\ LET f == Head(outq[l]) IN
       /\ outq' = [outq EXCEPT ![l] = Tail(@)]
       /\ IF ~PacedOn(l)
          THEN /\ PutWire(l, << f >>)
               /\ UNCHANGED << pq, pending, held, hold, paceOpen >>
          ELSE IF IsCtl(f) /\ ~paceOpen[l]
          THEN IF Len(pq[l]) > 0 \/ (Fix /\ pending[l] > 0)
               THEN /\ held' = [held EXCEPT ![l] = f]
                    /\ hold' = [hold EXCEPT ![l] = TRUE]
                    /\ UNCHANGED << pq, pending, paceOpen, wire, ctlOn, nba >>
               ELSE /\ paceOpen' = [paceOpen EXCEPT ![l] = TRUE]
                    /\ PutWire(l, << f >>)
                    /\ UNCHANGED << pq, pending, held, hold >>
          ELSE IF IsCtl(f)
          THEN /\ PutWire(l, << f >>)
               /\ UNCHANGED << pq, pending, held, hold, paceOpen >>
          ELSE /\ pq' = [pq EXCEPT ![l] = Append(@, f)]
               /\ pending' = [pending EXCEPT ![l] = @ + 1]
               /\ UNCHANGED << held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bvdone, bsess, breadv, bwanted, bstore, bq, idle >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

(* node.rs:1284-1308 the pacer task polls a unit and routes it to the link  *)
(* task's channel: it leaves the pacer queue (bulk_queued falls) before the *)
(* link task has sent it.                                                   *)
PacerRelease(l) ==
    /\ alive[l] /\ pq[l] # << >>
    /\ bq' = [bq EXCEPT ![l] = Append(@, Head(pq[l]))]
    /\ pq' = [pq EXCEPT ![l] = Tail(@)]
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bvdone, bsess, breadv, bwanted, outq, bstore,
                    pending, idle, held, hold, paceOpen, wire, ctlOn, nba >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

(* peer.rs:2441-2447 pace_recv: send the released unit, then release_first  *)
(* (2669-2679, from send_paced 2683-2686).                                  *)
CanRelease(l, pqLen, pend) == hold[l] /\ pqLen = 0 /\ (~Fix \/ pend = 0)

TakeBack(l) ==
    /\ alive[l] /\ bq[l] # << >>
    /\ LET f == Head(bq[l])
           pend == IF pending[l] > 0 THEN pending[l] - 1 ELSE 0
           rel == CanRelease(l, Len(pq[l]), pend)
       IN /\ bq' = [bq EXCEPT ![l] = Tail(@)]
          /\ pending' = [pending EXCEPT ![l] = pend]
          /\ PutWire(l, IF rel THEN << f, held[l] >> ELSE << f >>)
          /\ hold' = [hold EXCEPT ![l] = IF rel THEN FALSE ELSE @]
          /\ held' = [held EXCEPT ![l] = IF rel THEN NoF ELSE @]
          /\ paceOpen' = [paceOpen EXCEPT ![l] = IF rel THEN TRUE ELSE @]
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bvdone, bsess, breadv, bwanted, outq, bstore, pq, idle >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

(* peer.rs:2449-2459 the 100 ms tick: with IdleClear two ticks in a row     *)
(* with nothing bulk queued and units pending clear the count; then         *)
(* release_first.  A tick may fall between any two steps.                   *)
Tick(l) ==
    /\ PacedOn(l) /\ alive[l] /\ hold[l]
    /\ LET idleNow == IF Fix /\ IdleClear /\ pending[l] > 0 /\ Len(pq[l]) = 0
                      THEN idle[l] + 1 ELSE 0
           pend == IF Fix /\ IdleClear /\ idleNow >= 2 THEN 0 ELSE pending[l]
           rel == CanRelease(l, Len(pq[l]), pend)
       IN /\ (idleNow # idle[l] \/ pend # pending[l] \/ rel)
          /\ idle' = [idle EXCEPT ![l] = IF idleNow >= 2 THEN 0 ELSE idleNow]
          /\ pending' = [pending EXCEPT ![l] = pend]
          /\ IF rel
             THEN /\ PutWire(l, << held[l] >>)
                  /\ hold' = [hold EXCEPT ![l] = FALSE]
                  /\ held' = [held EXCEPT ![l] = NoF]
                  /\ paceOpen' = [paceOpen EXCEPT ![l] = TRUE]
             ELSE UNCHANGED << wire, ctlOn, nba, hold, held, paceOpen >>
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bvdone, bsess, breadv, bwanted, outq, bstore, pq, bq >>
    /\ UNCHANGED AVars /\ UNCHANGED OVars

-----------------------------------------------------------------------------
(* ---------------------------- receiver A -------------------------------- *)

ARegister(l) ==
    /\ ~areg[l] /\ alive[l]
    /\ areg' = [areg EXCEPT ![l] = TRUE]
    /\ aattr' = [aattr EXCEPT ![l] = Mutual]
    /\ UNCHANGED << averd, avdone, asess, win, opened, awanted, recent, chan, chanOpen, awire, astore >>
    /\ UNCHANGED << alive >> /\ UNCHANGED BVars /\ UNCHANGED OVars

AAttribute(l) ==
    /\ areg[l] /\ ~aattr[l] /\ alive[l]
    /\ aattr' = [aattr EXCEPT ![l] = TRUE]
    /\ UNCHANGED << areg, averd, avdone, asess, win, opened, awanted, recent, chan, chanOpen, awire, astore >>
    /\ UNCHANGED << alive >> /\ UNCHANGED BVars /\ UNCHANGED OVars

AVerdict(l) ==
    /\ aattr[l] /\ averd[l] = "none"
    /\ \E v \in VerdictSet(l) : averd' = [averd EXCEPT ![l] = v]
    /\ UNCHANGED << areg, aattr, avdone, asess, win, opened, awanted, recent, chan, chanOpen, awire, astore >>
    /\ UNCHANGED << alive >> /\ UNCHANGED BVars /\ UNCHANGED OVars

(* node.rs:1914-1955 at A: close -> the receiver is dropped (what it holds  *)
(* is lost); keep and alive -> session: LinkUp opens the window             *)
(* (replicate.rs:897).  SessionMayStop: the LinkUp handling ends the        *)
(* session after the window-opened count (driver.rs:597-602).               *)
AVerdictTask(l) ==
    /\ averd[l] # "none" /\ ~avdone[l]
    /\ avdone' = [avdone EXCEPT ![l] = TRUE]
    /\ IF averd[l] = "close" \/ ~alive[l]
       THEN /\ chanOpen' = [chanOpen EXCEPT ![l] = FALSE]
            /\ chan' = [chan EXCEPT ![l] = << >>]
            /\ UNCHANGED << asess, win, opened >>
       ELSE /\ \E stop \in (IF SessionMayStop THEN {FALSE, TRUE} ELSE {FALSE}) :
                 asess' = [asess EXCEPT ![l] = IF stop THEN "stop" ELSE "run"]
            /\ win' = [win EXCEPT ![l] = TRUE]
            /\ opened' = [opened EXCEPT ![l] = TRUE]
            /\ UNCHANGED << chan, chanOpen >>
    /\ UNCHANGED << areg, aattr, averd, awanted, recent, awire, astore >>
    /\ UNCHANGED << alive >> /\ UNCHANGED BVars /\ UNCHANGED OVars

(* node.rs:2149 route_inbound -> route_other 2426-2525: the frame's peer is *)
(* A's attribution of the link AT ARRIVAL.  Attributed: repl.try_send; a     *)
(* dropped receiver -> mesh_node_repl_closed (lost).  Unattributed: a Row or *)
(* Object goes to accord_enqueue -> accord_worker -> the store (2477-2494);  *)
(* a Have/Want is refused.                                                   *)
Deliver(l) ==
    /\ alive[l] /\ wire[l] # << >> /\ areg[l]
    /\ LET f == Head(wire[l]) IN
       /\ wire' = [wire EXCEPT ![l] = Tail(@)]
       /\ IF aattr[l]
          THEN IF chanOpen[l]
               THEN /\ chan' = [chan EXCEPT ![l] = Append(@, f)]
                    /\ fedAcc' = [fedAcc EXCEPT ![l] = @ \/ (f.k \in {"row", "obj"} /\ f.r \in BAccSet)]
                    /\ UNCHANGED astore
               ELSE UNCHANGED << chan, fedAcc, astore >>
          ELSE /\ astore' = IF f.k \in {"row", "obj"} THEN astore \cup {f.r} ELSE astore
               /\ UNCHANGED << chan, fedAcc >>
       \* the intake counts mesh_accord_row_received / _object_received (link scope)
       /\ accMoved' = [accMoved EXCEPT ![l] = @ \/ (~aattr[l] /\ f.k \in {"row", "obj"} /\ f.r \in BAccSet)]
    /\ UNCHANGED << areg, aattr, averd, avdone, asess, win, opened, awanted, recent, chanOpen, awire >>
    /\ UNCHANGED << alive, breg, battr, bdef, bverd, bvdone, bsess, breadv, bwanted, outq, bstore,
                    pq, bq, pending, idle, held, hold, paceOpen, ctlOn, nba >>
    /\ UNCHANGED << unsolS >>

(* replicate.rs:2511 on_frame.  Have/Want close the window (unless S1); a   *)
(* Have names rows A lacks -> Want (awire).  A Row: wanted -> ordinary      *)
(* apply (1824); recent -> duplicate (1827); else on_accord_row (1861):      *)
(* window open -> received and applied; closed -> mesh_row_unsolicited,     *)
(* dropped.  An Object goes to on_accord_object (1902): in-window received, *)
(* else outside_window: an accord counter either way.                        *)
ARead(l) ==
    /\ asess[l] = "run" /\ alive[l] /\ chan[l] # << >>
    /\ LET f == Head(chan[l]) IN
       /\ chan' = [chan EXCEPT ![l] = Tail(@)]
       /\ CASE f.k = "have" ->
                 LET w == f.s \ (astore \cup awanted[l]) IN
                 /\ win' = [win EXCEPT ![l] = IF RuleS1 THEN @ ELSE FALSE]
                 /\ awanted' = [awanted EXCEPT ![l] = @ \cup w]
                 /\ awire' = [awire EXCEPT ![l] = IF w # {} THEN Append(@, w) ELSE @]
                 /\ UNCHANGED << recent, astore, unsolS, accMoved >>
            [] f.k = "want" ->
                 /\ win' = [win EXCEPT ![l] = IF RuleS1 THEN @ ELSE FALSE]
                 /\ UNCHANGED << awanted, awire, recent, astore, unsolS, accMoved >>
            [] f.k = "row" /\ f.r \in awanted[l] ->
                 /\ astore' = astore \cup {f.r}
                 /\ awanted' = [awanted EXCEPT ![l] = @ \ {f.r}]
                 /\ recent' = [recent EXCEPT ![l] = @ \cup {f.r}]
                 /\ UNCHANGED << win, awire, unsolS, accMoved >>
            [] f.k = "row" /\ f.r \in recent[l] ->
                 UNCHANGED << win, awanted, awire, recent, astore, unsolS, accMoved >>
            [] f.k \in {"row", "obj"} /\ win[l] ->
                 /\ astore' = astore \cup {f.r}
                 /\ recent' = [recent EXCEPT ![l] = IF f.k = "row" THEN @ \cup {f.r} ELSE @]
                 /\ accMoved' = [accMoved EXCEPT ![l] = TRUE]
                 /\ UNCHANGED << win, awanted, awire, unsolS >>
            [] OTHER ->
                 /\ unsolS' = IF l = "S" /\ f.r \in BAccSet /\ f.r \notin astore
                              THEN unsolS \cup {f.r} ELSE unsolS
                 /\ accMoved' = [accMoved EXCEPT ![l] = @ \/ f.k = "obj"]
                 /\ UNCHANGED << win, awanted, awire, recent, astore >>
    /\ UNCHANGED << areg, aattr, averd, avdone, asess, opened, chanOpen >>
    /\ UNCHANGED << alive >> /\ UNCHANGED BVars /\ UNCHANGED << fedAcc >>

(* dialer.rs tie-break: the policy closes the loser once it has seen it     *)
(* attributed; everything on it is lost.                                    *)
CloseLoser ==
    /\ alive["L"] /\ (battr["L"] \/ aattr["L"])
    /\ alive' = [alive EXCEPT !["L"] = FALSE]
    /\ chanOpen' = [chanOpen EXCEPT !["L"] = FALSE]
    /\ chan' = [chan EXCEPT !["L"] = << >>]
    /\ wire' = [wire EXCEPT !["L"] = << >>]
    /\ awire' = [awire EXCEPT !["L"] = << >>]
    /\ outq' = [outq EXCEPT !["L"] = << >>]
    /\ pq' = [pq EXCEPT !["L"] = << >>]
    /\ bq' = [bq EXCEPT !["L"] = << >>]
    /\ UNCHANGED << breg, battr, bdef, bverd, bvdone, bsess, breadv, bwanted, bstore,
                    pending, idle, held, hold, paceOpen, ctlOn, nba >>
    /\ UNCHANGED << areg, aattr, averd, avdone, asess, win, opened, awanted, recent, astore >>
    /\ UNCHANGED OVars

Next ==
    \/ \E l \in Links :
          \/ BRegister(l) \/ BAttribute(l) \/ BVerdict(l) \/ BVerdictTask(l)
          \/ BWant(l) \/ BServe(l) \/ BReadvertise(l)
          \/ TakeOut(l) \/ PacerRelease(l) \/ TakeBack(l) \/ Tick(l)
          \/ ARegister(l) \/ AAttribute(l) \/ AVerdict(l) \/ AVerdictTask(l)
          \/ Deliver(l) \/ ARead(l)
    \/ CloseLoser

\* Every behaviour is finite (each action consumes a bounded resource), so
\* weak fairness on Next drives each run to a state where nothing is enabled.
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

-----------------------------------------------------------------------------
Goal == BAccSet \subseteq astore

\* Under weak fairness A's store eventually holds B's accord set.
AccordReachesOnSurvivor == <>[]Goal

Terminal == ~ENABLED Next

\* With every behaviour finite and WF_vars(Next), <>[]Goal is equivalent to:
GoalAtEnd == Terminal => Goal

\* No accord row sent on the survivor reaches A's session after the window
\* closed, unwanted and not held (mesh_row_unsolicited / outside_window).
NoAccordRowDroppedUncounted == unsolS = {}

\* At B's end of each link no Have/Want goes on the wire before B's accord frames.
NothingBeforeAccord == \A l \in Links : ~nba[l]

\* The real-store symptom as a terminal state: on the survivor A's channel
\* was fed accord frames, the window opened, and no accord counter moved.
\* Checked without ENABLED: either the session ended/stalled with the window
\* opened and accord frames fed, or a running session drained its channel of
\* fed accord frames and no accord counter moved (they came in as wanted rows
\* or as unsolicited rows).
NoRealStoreSymptom ==
    ~(fedAcc["S"] /\ opened["S"] /\ ~accMoved["S"]
      /\ (asess["S"] = "stop" \/ (asess["S"] = "run" /\ chan["S"] = << >>)))

TypeOK == \A l \in Links : pending[l] \in 0..8 /\ idle[l] \in 0..2
=============================================================================
