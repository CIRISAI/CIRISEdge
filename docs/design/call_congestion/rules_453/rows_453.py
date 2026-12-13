"""Scenarios for rows R24-R28 and R29's advertised-latency clause; imported by
run_rules.py (see its docstring)."""
import os


def register(add, B, S):
    # ---------------------------------------------------------------- R24
    sc = dict(MaxMarks=240, SeqMod=16, MaxOut=3, MaxSend=2, H=8)
    add("R24-sendclock", "SendClock", dict(sc, Clock=S("send")),
        invs=["TypeOK", "SendClockExact", "NeverOverReads"])
    add("R24-sendclock-marks3", "SendClock", dict(sc, Clock=S("send"), MaxMarks=3),
        invs=["TypeOK", "SendClockExact", "SendClockBounded", "NeverOverReads"])
    add("R24-sendclock-seqmod8", "SendClock", dict(sc, Clock=S("send"), SeqMod=8),
        invs=["TypeOK", "SendClockExact", "NeverOverReads"])
    add("R24-oldest-since", "SendClock", dict(sc, Clock=S("oldest_since")),
        invs=["TypeOK", "SendClockExact"])
    # ---------------------------------------------------------------- R25
    ub = dict(QMax=4, PMax=2, Enter=2, Leave=1, Clear=4, Latch=8, StaleT=4,
              SlowOnly=S("any"))
    for n in (1, 2, 3):
        add(f"R25-backlog-n{n}", "UplinkBacklog", dict(ub, N=n),
            invs=["TypeOK", "OnePeerIsNotOwn", "OwnQueueSeen", "OwnStaleSeen",
                  "BackloggedStalled", "DrainStalled", "NoRelayOfferStalled"])
    add("R25-backlog-n3-slowkept", "UplinkBacklog", dict(ub, N=3, SlowOnly=S("kept")),
        invs=["TypeOK"], props=["DrainEnds"])
    # ---------------------------------------------------------------- R26
    st = dict(C=2, MMax=4, CtlMax=1, LMax=14, StaleT=3)
    for bound in (3, 5, 6, 7):
        add(f"R26-stale-bound{bound}", "StaleAtSender", dict(st, Rule=S("stale"), Bound=bound),
            invs=["TypeOK", "ArrivalBound"])
    add("R26-stale", "StaleAtSender", dict(st, Rule=S("stale"), Bound=99),
        invs=["TypeOK", "ControlNeverHeld"], props=["Drains"])
    add("R26-none", "StaleAtSender", dict(st, Rule=S("none"), Bound=99),
        invs=["TypeOK", "ControlNeverHeld"], props=["Drains"])
    # ---------------------------------------------------------------- R27
    af = dict(Budget=16, Near=1, Step=40, DMax=20, WMax=4, MaxSteps=1, Rolls=1,
              MaxReanchor=1, Shift=S("none"), SinceCap=2)
    for fl in ("current", "confirm", "confirm0"):
        add(f"R27-age-{fl}", "AgeFloor", dict(af, Floor=S(fl)),
            invs=["TypeOK", "NoFalseStale", "NoFalseStaleHandout", "StaleCaught",
                  "NeverForwardStale", "HandedFresh"])
        add(f"R27-age-{fl}-nostep", "AgeFloor", dict(af, Floor=S(fl), MaxSteps=0),
            invs=["TypeOK", "NoFalseStale", "StaleCaught", "HandedFresh"])
    # R27 clock steps that stay (no one-chunk step; re-anchor on any chunk)
    for fl in ("confirm", "current", "confirm0"):
        for sh in ("ahead", "back"):
            c = dict(af, Floor=S(fl), MaxSteps=0, Shift=S(sh), Rolls=0,
                     MaxReanchor=12, SinceCap=12, DMax=4, WMax=0)
            add(f"R27-shift-{sh}-{fl}", "AgeFloor", c,
                invs=["TypeOK", "LivesAtOnce", "LivesAfterShift"])
            add(f"R27-shift-{sh}-{fl}-roll", "AgeFloor",
                dict(c, Rolls=1, MaxReanchor=1, SinceCap=2),
                invs=["TypeOK", "LivesAfterRoll"])
    # ---------------------------------------------------------------- R28
    eb = dict(C=4, RMin=2, RMax=8, VMax=4, S=2, LMax=24, FastT=8, LiftT=12,
              WMax=3, KWire=3, DebtMax=8, FloorDebit=S("all"), Ctl=S("r28"))
    for deb in ("all", "floor_only"):
        add(f"R28-budget-{deb}", "EgressBudget", dict(eb, Floor=B(True), FloorDebit=S(deb)),
            invs=["TypeOK", "FirstWireWait", "AudioBeforeVideo", "VideoBeforeBulk",
                  "BulkWaitBound", "FloorDebtBounded", "WithinRate", "QueueBounded"],
            props=["BulkServed"])
    for kw in (4, 5, 6):
        add(f"R28-firstwait-k{kw}", "EgressBudget", dict(eb, Floor=B(True), KWire=kw),
            invs=["TypeOK", "FirstWireWait"])
    add("R28-budget-nofloor", "EgressBudget", dict(eb, Floor=B(False)),
        invs=["TypeOK", "BulkWaitBound"], props=["BulkServed"])
    # ---------------------------------------------------- R29 (second clause)
    ra = dict(Life=10, AMax=10, StaleB=8, Parent=3, HalfRtt=1)
    for keep in ("last", "max"):
        add(f"R29b-advert-{keep}", "RelayAdvert", dict(ra, Keep=S(keep)),
            invs=["TypeOK", "AdvOverParent", "AdvOverDrops", "AdvStillLate"])
    # ---------------------------------------------------------------- R30
    pt = dict(Period=5, Cap=12, Contacts=B(False), Anon=B(True), SilentTier=B(False),
              DirectNotify=B(False), FailNotify=B(False), TierNotify=B(False))
    pinv = ["TypeOK", "GatesEqual", "GatesEqualAlways", "DirectBound",
            "NoEscalationWhileFalse", "NoProposalWhileAnonymous", "RetryStops",
            "EscalationSettled", "ProposalSettled", "RetrySettled", "DirectSettled"]
    for code in ("fixed", "asbuilt"):
        for acc in ("room", "identified"):
            add(f"R30-{code}-{acc}", "PunchTrust", dict(pt, Code=S(code), Accept=S(acc)),
                invs=pinv)
    add("R30-fixed-room-silent", "PunchTrust",
        dict(pt, Code=S("fixed"), Accept=S("room"), SilentTier=B(True)), invs=pinv)
    add("R30-fixed-room-contacts", "PunchTrust",
        dict(pt, Code=S("fixed"), Accept=S("room"), Contacts=B(True), Anon=B(False)),
        invs=pinv)
    add("R30-fixed-room-roomonly", "PunchTrust",
        dict(pt, Code=S("fixed"), Accept=S("room"), Anon=B(False)), invs=pinv)
    add("R30-fixed-room-directnotify", "PunchTrust",
        dict(pt, Code=S("fixed"), Accept=S("room"), DirectNotify=B(True)), invs=pinv)
    # the three fixes sent to nat-reach, separately and together (with the
    # silent tier and one-way contacts in play)
    allin = dict(pt, Code=S("fixed"), Accept=S("room"), SilentTier=B(True), Contacts=B(True))
    for tag, fx in (("failnotify", dict(FailNotify=B(True))),
                    ("tiernotify", dict(TierNotify=B(True))),
                    ("directnotify2", dict(DirectNotify=B(True))),
                    ("allfixes", dict(FailNotify=B(True), TierNotify=B(True),
                                      DirectNotify=B(True)))):
        add(f"R30-fix-{tag}", "PunchTrust", dict(allin, **fx), invs=pinv)
    # ---------------------------------------------------------------- R31
    for rule in ("e356", "c1545", "stale", "both"):
        for liar in (False, True):
            c = dict(Rule=S(rule), USet="{0, 1, 2, 3}", LSet="{0, 1, 2, 3, 4}", GSet="{1, 2}",
                     CapEnd=32, H=90, Liar=B(liar),
                     ChunkCap=24, NCSet="{4, 8, 14}", SelfStamp=B(False))
            add(f"R31-{rule}{'-liar' if liar else ''}", "RoomStamps", c,
                invs=["ChildKeepsRelay", "RelayKeepsP", "LiarBounded", "StandbyKept"])
    for rule in ("e356", "both"):
        c = dict(Rule=S(rule), USet="{0, 1, 2, 3}", LSet="{0, 1, 2, 3, 4}", GSet="{1, 2}",
                 CapEnd=32, H=90, Liar=B(False), ChunkCap=24, NCSet="{4, 8, 14}",
                 SelfStamp=B(True))
        add(f"R31-{rule}-selfstamp", "RoomStamps", c,
            invs=["ChildKeepsRelay", "RelayKeepsP", "StandbyKept"])
    # ---------------------------------------------------------------- R32
    rb = dict(CapEnd=32, H=80, USet="{0, 1, 2, 3}", LSet="{0, 1, 2, 3, 4}", GSet="{1, 2}",
              DSet="{1}", RunSet="{1}", PauseSet="{0}", LapseRestarts=B(True),
              SelfStamp=B(False))
    for thr in (2, 1):
        add(f"R32-honest-thr{thr}", "RoomBuilt", dict(rb, Liar=B(False), ThrS=thr),
            invs=["MovedKeepsRelay", "RelayKeepsP"])
    add("R32-liar-only", "RoomBuilt", dict(rb, Liar=B(True), ThrS=2, CapEnd=0, H=120,
        DSet="{1, 2}", RunSet="{4, 8, 12, 16, 20, 24, 40}", PauseSet="{0, 4, 8, 10, 11, 12, 14}",
        USet="{0}", LSet="{0}", GSet="{1}"), invs=["LiarOnlyBound", "LiarGone"])
    add("R32-liar-only-nolapse", "RoomBuilt", dict(rb, Liar=B(True), ThrS=2, CapEnd=0, H=120,
        DSet="{1, 2}", RunSet="{4, 8, 12, 16, 20, 24, 40}", PauseSet="{0, 4, 8, 10, 11, 12, 14}",
        USet="{0}", LSet="{0}", GSet="{1}", LapseRestarts=B(False)),
        invs=["LiarOnlyBound", "LiarGone"])
    add("R32-honest-thr2-nolapse", "RoomBuilt", dict(rb, Liar=B(False), ThrS=2,
        LapseRestarts=B(False)), invs=["MovedKeepsRelay", "RelayKeepsP"])
    # ---------------------------------------------------------------- R33
    for order in ("fifo", "chatfirst"):
        for bound in (120, 40):
            add(f"R33-{order}-b{bound}", "BulkPacers",
                dict(RSet="{32, 64, 128}", SSet="{20, 75, 150}", Chat=10, NEnv=10, Lanes=1,
                     Order=S(order), Bound=bound, Ann=0),
                invs=["ChatWithin"])
    add("R33-fifo-announce", "BulkPacers",
        dict(RSet="{32, 64, 128}", SSet="{75}", Chat=10, NEnv=10, Lanes=1,
             Order=S("fifo"), Bound=400, Ann=3), invs=["ChatArrives"])
    # R32 against squash/45.3 as built: A (no lapse restart) + B (SelfStamp)
    asb = dict(rb, LapseRestarts=B(False), SelfStamp=B(True))
    add("R32abc-honest", "RoomBuilt", dict(asb, Liar=B(False), ThrS=2),
        invs=["MovedKeepsRelay", "RelayKeepsP"])
    add("R32abc-honest-g4", "RoomBuilt", dict(asb, Liar=B(False), ThrS=2, GSet="{3, 4}"),
        invs=["MovedKeepsRelay", "RelayKeepsP"])
    add("R32abc-liar-only", "RoomBuilt", dict(asb, Liar=B(True), ThrS=2, CapEnd=0, H=120,
        DSet="{1, 2}", RunSet="{4, 8, 12, 16, 20, 24, 40}", PauseSet="{0, 4, 8, 10, 11, 12, 14}",
        USet="{0}", LSet="{0}", GSet="{1}"), invs=["LiarOnlyBound", "LiarGone"])
    # ---------------------------------------------------------------- R34
    for rule in ("asbuilt", "moversFirst", "keepSpared"):
        add(f"R34-{rule}", "ShedMovers", dict(Rule=S(rule)), invs=["MoversParented"])
    # ---------------------------------------------------------------- R35 (TLC)
    for ctl in ("asbuilt451", "best", "pick"):
        add(f"R35-{ctl}", "EgressBudget", dict(eb, Floor=B(True), FloorDebit=S("floor_only"),
            Ctl=S(ctl), KWire=5),
            invs=["TypeOK", "FirstWireWait", "AudioBeforeVideo", "VideoBeforeBulk",
                  "BulkWaitBound", "WithinRate", "QueueBounded", "AgeBound",
                  "NeverLiftedUnderCap"], props=["BulkServed"])
    # ------------------------------------------------- M1 Receive.tla (P-RECV)
    rv = dict(RefreshAfter=4, ServeMax=12, CheckRetry=20, RetryAfterFail=4, ReadMax=6, HoldMax=256, H=28)
    for mode in ("asbuilt", "spec", "fixed"):
        for hold in (True, False):
            add(f"M1-{mode}-hold{int(hold)}", "ReceiveScn", dict(rv, Mode=S(mode), Hold=B(hold)),
                invs=["TypeOK", "LoopNeverBlocks", "NoDeliveryPastRevocation", "InOrder",
                      "HoldBounded", "NoCheckStarvation", "NoWaitWithoutFailure"])
    # ------------------------------------------------- M2 LinkPath.tla (P-PATH)
    for mode in ("asbuilt", "spec", "fixed"):
        add(f"M2-{mode}", "LinkPathScn", dict(Mode=S(mode), RaceAfter=4, NoPath=20, Setups="{2, 3, 4}", H=26),
            invs=["TypeOK", "AtMostOneLeg", "OneLegAtEnd", "NoWastedLink", "StuckIsRaced",
                  "StuckAlwaysRaced"])
        # a slow but standing path (1.5 s, a phone's uplink at its worst)
        add(f"M2slow-{mode}", "LinkPathScn", dict(Mode=S(mode), RaceAfter=4, NoPath=20, Setups="{2, 6}", H=26),
            invs=["TypeOK", "AtMostOneLeg", "NoWastedLink"])
    # ------------------------------------------------- M3 Tree.tla (P-TREE)
    for mode in ("asbuilt", "spec"):
        add(f"M3-{mode}", "TreeScn", dict(Mode=S(mode), K=3, Latch=8, LiftT=12, Admit=4,
            CapFrom=2, CapTo=40, H=82),
            invs=["TypeOK", "NoRelayUnderHeldCap", "NoThrash", "ReleaseBounded", "QueueBounded"])
    # ------------------------------------------------- M4/M5 Estimate.tla (P-EST)
    for mode in ("asbuilt", "spec", "exact"):
        for cut in ("slope", "onecopy", "report"):
            add(f"M45-{mode}-{cut}", "EstimateScn", dict(Mode=S(mode), FirstCut=S(cut), Fan=35,
                Cap=3, OneCopy=5, SchedMax=3, OQB=60, H=16),
                invs=["TypeOK", "DetectWithin1s", "UnderCapWithin2s", "UnderCapInTwoCuts",
                      "NoFalseBacklog", "OnsetQueueBounded"])
            # calm uplink (no cap binds): only the scheduler's queue swings;
            # does the reading stay under 400 ms (the "now" approximation)?
            add(f"M45c-{mode}-{cut}", "EstimateScn", dict(Mode=S(mode), FirstCut=S(cut), Fan=1,
                Cap=3, OneCopy=5, SchedMax=3, OQB=60, H=10),
                invs=["TypeOK", "NoFalseBacklog"])
            # the onset flood's peak, per first-cut rule (the smallest OQB that passes)
            if mode == "exact":
                for oqb in (55, 60, 65, 70, 75, 80, 85):
                    add(f"M45q-{cut}-oqb{oqb}", "EstimateScn", dict(Mode=S(mode), FirstCut=S(cut),
                        Fan=35, Cap=3, OneCopy=5, SchedMax=3, OQB=oqb, H=16),
                        invs=["TypeOK", "OnsetQueueBounded"])
    # ------------------------------------------------- M6 Feedback.tla (P-FEED)
    fb = dict(Cap=25, Demand="{10, 40}", RMin=6, RMax=40, OverPct=55, H=18)
    for qb in (20, 30, 40):
        add(f"M6-none-qb{qb}", "FeedbackScn", dict(fb, Apply=S("none"), Units=S("same"), Liar=B(False), QB=qb),
            invs=["TypeOK", "QueueWithin"])
    add("M6-none-same-liar0", "FeedbackScn", dict(fb, Apply=S("none"), Units=S("same"), Liar=B(False), QB=40),
        invs=["TypeOK", "NoSpuriousCut", "NoAppLimitedCollapse"])
    for apply_ in ("continuous", "cut", "gcc"):
        for units in ("same", "frame"):
            for liar in (False, True):
                add(f"M6-{apply_}-{units}-liar{int(liar)}", "Feedback",
                    dict(fb, Apply=S(apply_), Units=S(units), Liar=B(liar), QB=40),
                    invs=["TypeOK", "NoSpuriousCut", "NoAppLimitedCollapse", "QueueWithin"])
    # ------------------------------------------------- M7 Classes.tla (P-PACE classifier)
    # RETIRED from the 47 gate (lead, 2026-11-30): SC-* checks the same module with
    # every property M7 had and more (OrdersAgree, Pairs, the reach pairs).
    for rule in () if os.environ.get("RULES_47_GATE") else ("asspecified", "fixed"):
        add(f"M7-{rule}", "Classes", dict(LabelRule=S(rule)),
            invs=["TypeOK", "LabelNamesFamily"])
    # ------------------------------------------------- M5 Pacer.tla (P-PACE)
    for mode in ("asbuilt", "spec"):
        add(f"M5-{mode}", "PacerScn", dict(Mode=S(mode), RSet="{2, 4, 8}", USet="{0, 2, 6}",
            PQB=6, H=12),
            invs=["TypeOK", "PacerNotBottleneck", "RefusalsNotFed", "ControlFirst", "ChargedOnce"])
    # ------------------------------------------------- M8 Liveness.tla (P-LIVE)
    for mode in ("asbuilt", "spec"):
        add(f"M8-{mode}", "LivenessScn", dict(Mode=S(mode), Forge=B(True), MaxSeq=3, Epochs=2, H=10),
            invs=["TypeOK", "ForgedMeansBadSignature", "NoOvertakenForward"])
    # ------------------------------------------------- E1 EstimateRate.tla (P-EST, the rate)
    er = dict(MinR=4, CapU=16, Big=64, WantHi=30, WantLo=4, CapTo=64, PauseLen=16,
              ReportLag=2, LiftBy=40, SettleT=16, PinT=12, H=106)
    for ctl in ("asbuilt4531", "pick35b", "pick"):
        for pause in (False, True):
            add(f"E1-{ctl}-pause{int(pause)}", "EstimateRate", dict(er, Ctl=S(ctl), Pause=B(pause), Jitter=B(False)),
                invs=["TypeOK", "FirstCutFromUse", "NoOpCutNoStamp", "NoFallWhileClear", "NotPinned",
                      "NoLiftWhileBinding", "LiftsAfterCap", "AgeBound"])
    for ctl in ("asbuilt4531", "pick35b", "pick"):
        add(f"E1trace-{ctl}", "EstimateRate", dict(er, Ctl=S(ctl), Pause=B(True), Jitter=B(False)), invs=["TypeOK", "EndTrace"])
    for ctl in ("asbuilt4531", "pick"):
        add(f"E1j-{ctl}", "EstimateRate", dict(er, Ctl=S(ctl), Pause=B(True), Jitter=B(True)),
            invs=["TypeOK", "FirstCutFromUse", "NoOpCutNoStamp", "NoFallWhileClear", "NotPinned",
                  "NoLiftWhileBinding", "LiftsAfterCap", "AgeBound"])
    # ------------------------------------------------- E2 PacerBucket.tla (P-PACE, the bucket)
    pb = dict(R=64, BulkSizes="{40, 320}", EngageAt=1, LiftAt=6, ReengageAt=8, WMax=8, H=11)
    for name, order, lift, frag in (("asbuilt", "arrival", "frozen", 320), ("strict", "strict", "frozen", 320),
                                    ("spec", "strict", "reset", 40), ("specarrival", "arrival", "reset", 40)):
        add(f"E2-{name}", "PacerBucket", dict(pb, Order=S(order), Lift=S(lift), FragMax=frag,
                                               Blob=B(False), BlobRule=S("run"), RunMax=3, BlobSizes="{40}"),
            invs=["TypeOK", "AudioNotStarvedByLower", "VideoNotStarvedByBulk", "FreshBudgetClean",
                  "WithinRate", "BulkWaitBound"])
    # 47.0: the blob class (file pieces) below bulk, with the 3:1 run rule
    for rule in ("bulkfirst", "run"):
        add(f"E2blob-{rule}", "PacerBucket", dict(pb, Order=S("strict"), Lift=S("reset"), FragMax=40,
                                                  Blob=B(True), BlobRule=S(rule), RunMax=3, BlobSizes="{40, 120}",
                                                  BulkSizes="{40, 320}", H=12),
            invs=["TypeOK", "AudioNotStarvedByLower", "VideoNotStarvedByBulk", "FreshBudgetClean",
                  "BlobNotStarvedByRows", "ReachBlobWaits"])
    # ------------------------------------------------- E3 Hold.tla (P-HOLD)
    for mode in ("onionExit", "saf", "lxmfServe", "spec"):
        add(f"E3-{mode}", "HoldScn", dict(Mode=S(mode), Cap=2, MaxDep=4, DrainBy=3),
            invs=["TypeOK", "NeverTrims", "RefusedByName", "NoLiveHeld", "GrantGated",
                  "DeliveredMeansFetched", "DrainOnWake", "InOrderDrain"])
    # ------------------------------------------------- E4 Route.tla (P-ROUTE)
    for acc in ("asbuilt", "spec"):
        add(f"E4-accept-{acc}", "RouteScn", dict(Accept=S(acc), Choose=S("walk"), HoldCap=1, RateCap=2,
            MaxPkts=6, Periods=1),
            invs=["TypeOK", "ResendAfterHold", "ReplayRefused", "ShapedOnly", "RatesBeforeDecap"])
    for ch in ("deal", "cache", "walk"):
        add(f"E4-choose-{ch}", "RouteScn", dict(Accept=S("spec"), Choose=S(ch), HoldCap=1, RateCap=2,
            MaxPkts=5, Periods=3),
            invs=["TypeOK", "GuardSticky", "NoReuseAcrossPeriods", "OneRelayPerOwner", "Hop2OutsideRooms"])
    # ------------------------------------------------- S-EST Estimate.tla (Step + Env)
    es = dict(MinR=4, CapU=16, Big=64, Want=29, CapTo=32, SwSet="{0}", ReportLag=2, OrderFree=B(False), H=76)
    est_invs = ["TypeOK", "FirstCutFromUse", "NoOpCutNoStamp", "NoFallWhileClear", "NotPinned",
                "LiftsAfterCap", "NoLiftUnderCap", "AgeBound", "NoFalseBacklog", "DetectWithin1s"]
    est_reach = ["ReachFirstCut", "ReachOverInForce", "ReachClearInForce", "ReachDenial", "ReachLift",
                 "ReachSettled", "ReachSchedWait", "ReachCut"]
    for v in ("shipped4531", "pick35b", "spec"):
        for liar in ("none", "deny", "silent"):
            add(f"SE-{v}-{liar}", "Estimate", dict(es, Variant=S(v), Liar=S(liar)),
                invs=est_invs + est_reach)
        # the scheduler's wait swings (0 or 500 ms) on a calm uplink: the reading's clock
        add(f"SEsw-{v}", "Estimate", dict(es, Variant=S(v), Liar=S("none"), SwSet="{0, 500}", CapTo=3, H=24),
            invs=["TypeOK", "NoFalseBacklog", "ReachSchedWait"])
        # the FIFO order of control and media free, over the onset and the settle (6 s)
        add(f"SEord-{v}", "Estimate", dict(es, Variant=S(v), Liar=S("deny"), OrderFree=B(True), H=24),
            invs=["TypeOK", "FirstCutFromUse", "NoOpCutNoStamp", "NoFallWhileClear", "NotPinned",
                  "DetectWithin1s", "ReachFirstCut", "ReachCut", "ReachDenial"])
    for v in ("shipped4531", "spec"):
        add(f"SEtrace-{v}", "Estimate", dict(es, Variant=S(v), Liar=S("none")), invs=["TypeOK", "EndTrace"])
    # ------------------------------------------------- S-PACE Pacer.tla (Step + Env)
    pc = dict(R=64, BulkSizes="{40, 320}", CtlSizes="{0, 80, 400}", EngageAt=1, LiftAt=5,
              ReengageAt=7, H=9)
    # RETIRED from the 47 gate (lead, 2026-11-30): the tick-batched Pacer cannot finish
    # under the 5-minute cap and is replaced by PacerWake.tla (PW-*: the poll and wake the
    # code runs, every-class poll) and PacerBucket.tla (E2-*, E2blob-*: the take rule,
    # starvation shadows, floor reset, rate, the blob class).
    for v, frag in () if os.environ.get("RULES_47_GATE") else (("shipped4531", 320), ("spec", 40)):
        add(f"SP-{v}", "Pacer", dict(pc, Variant=S(v), FragMax=frag),
            invs=["TypeOK", "AudioNotStarvedByLower", "VideoNotStarvedByBulk", "FreshBudgetClean",
                  "PacerNotBottleneck", "ChargedOnce", "NoLateTransmit", "WithinRate",
                  "ReachAudioContention", "ReachReengage", "ReachBudgetBinds", "ReachForwarded"])
    # ------------------------------------------------- 47.0 PacerWake.tla (mesh::pace, poll and wake)
    for v in ("floordiv", "mainonly", "idle", "cap20", "toponly", "spec"):
        add(f"PW-{v}", "PacerWake", dict(Variant=S(v), Rates="{64, 16}", MaxOffers=3, MaxObs=2, QCap=2,
            Steps="{50}", H=700),
            invs=["TypeOK", "PacerAlwaysProgressesOrSleeps", "WakeIsProductive", "NoEndlessSleep",
                  "ReachWake", "ReachTimerFired", "ReachStaleDrop", "ReachFloorSend", "ReachLowRate"])
    # ------------------------------------------------- 47.0 RequiredFirst.tla (replication class 0 first)
    for v in ("fifo", "classed", "spec"):
        add(f"RF-{v}", "RequiredFirst", dict(Variant=S(v), Cap=2, H=24),
            invs=["TypeOK", "RequiredBeforeAnyWalk", "NeverHeldBehindLower",
                  "ReachLateZero", "ReachFullLower", "ReachDelivered"])
    # ------------------------------------------------- 47.0 PieceGate.tla (blob tickets)
    # at the code's ratio (node gate half the queue) the refusal is unreachable;
    # the stress row puts the queue under the gate so every path is exercised
    for v in ("leakrefuse", "evict", "spec"):
        for name, q in (("ratio", 4), ("stress", 1)):
            add(f"PG-{v}-{name}", "PieceGate", dict(Variant=S(v), PerLink=2, PerNode=3, QCap=q, MaxAsks=6),
                invs=["TypeOK", "TicketsBounded", "TicketsExact", "NoDoubleRelease", "PieceNeverEvicted",
                      "ReachRefused", "ReachGateFull"])
    # ------------------------------------------------- 47.0 Mailbox.tla (sealed envelopes)
    for v in ("evict", "holdroom", "code", "keep"):
        add(f"MB-{v}", "Mailbox", dict(Variant=S(v), K=3, PerR=2, Total=3, SeenCap=2, MaxHold=4,
            MaxFill=3, H=8),
            invs=["TypeOK", "FloodNeverEvictsOthers", "RoomBodyNeverHeld", "RoomBodyNeverFromStranger",
                  "DeliveredAtMostOnce", "ReachFloodRefused", "ReachForgotten", "ReachBusyRefusal",
                  "ReachDelivered"])
    # ------------------------------------------------- CIRISServer#982 PersonMailbox.tla (one person, two nodes)
    # claim_person = the hole, claim_own = the fix, fanout = per-node at-most-once;
    # seenlong: F's seen table outlives its hold (an envelope ttl or max_hold
    # under MAX_SEALED_TTL_S), so a same-id re-send past the hold is swallowed;
    # two_answer / adv_lists: Server's planted breaks at the mailbox layer;
    # lossy: a Sealed frame may be lost (code: a forward keeps no copy, and
    # keep: F keeps a copy and re-drains before expiry). Liveness is per
    # envelope (SF on inv's own successful re-drain).
    # claim_roster*: envelopes addressed to the roster with a key hint.
    safety = ["TypeOK", "OpenedByHolder", "NoDeliveredWithoutOpen", "DeliveredAtMostOncePerNode",
              "DeliveredAtMostOncePerPerson"]
    reach = ["ReachOpened", "ReachExpired", "ReachDrained", "ReachForwarded", "ReachDupAnswered",
             "ReachLateB"]
    pm_rest = dict(KeyHolders='{"B"}', Lease=2, Settle=0, ReplBound=1, MayKill=B(False))
    for name, v, seen, lose, keep in (
            ("claim_person", "claim_person", 2, False, False),
            ("claim_own", "claim_own", 2, False, False),
            ("fanout", "fanout", 2, False, False),
            ("claim_own-seenlong", "claim_own", 4, False, False),
            ("two_answer", "two_answer", 2, False, False),
            ("adv_lists", "adv_lists", 2, False, False),
            ("claim_own-lossy", "claim_own", 2, True, False),
            ("claim_own-lossy-keep", "claim_own", 2, True, True),
            # roster addressing (ruled 12-11): every node claims the roster id,
            # only the hinted key's holder delivers; NotHolder -> F re-routes
            ("claim_roster", "claim_roster", 2, False, False),
            ("claim_roster-keep", "claim_roster", 2, False, True),
            ("claim_roster-lossy", "claim_roster", 2, True, False),
            ("claim_roster-lossy-keep", "claim_roster", 2, True, True)):
        bounded = [] if lose else ["EventuallyOpened", "ResendReaches"]
        rost = ["ReachRerouted", "ReachInherited", "ReachInheritedLate"] if v == "claim_roster" else []
        add(f"PM-{name}", "PersonMailbox", dict(Variant=S(v), MaxHold=2, SeenLife=seen, MaxSends=2,
            MaxAttachA=2, H=5, LoseSealed=B(lose), Keep=B(keep), **pm_rest),
            invs=safety[:3] + bounded + safety[3:] + ["DeliveredAtMostOncePerRosterKey"] + reach + rost,
            props=["InvEventuallyOpened"])
    # roster_fanout_claim (Eric 12-12: build on persist's session:claim:v1 /
    # handler_for): fan out to every roster node, F keeps the roster's copy to
    # expiry, the key holder claims and acts. Per-delivery properties do not
    # apply (every node receives by design); the act properties do.
    for name, lose, holders, settle, kill in (
            ("roster_fanout_claim", False, '{"B"}', 0, False),
            ("roster_fanout_claim-lossy", True, '{"B"}', 0, False),
            ("roster_fanout_claim-two", False, '{"A", "B"}', 0, True),
            ("roster_fanout_claim-two-settle", False, '{"A", "B"}', 1, True),
            ("roster_fanout_claim-two-settle-lossy", True, '{"A", "B"}', 1, True)):
        add(f"PM-{name}", "PersonMailbox", dict(Variant=S("roster_fanout_claim"), MaxHold=2, SeenLife=2,
            MaxSends=2, MaxAttachA=2, H=5, LoseSealed=B(lose), Keep=B(True), KeyHolders=holders,
            Lease=2, Settle=settle, ReplBound=1, MayKill=B(kill)),
            invs=["TypeOK", "ActedOnlyByClaimHolder", "ClaimHolderHoldsKey", "ActedOnlyByKeyHolder",
                  "AtMostOneActPerRosterSession", "ActedByGlobalHandler", "DeliveredAtMostOncePerNode",
                  "ReachActed", "ReachRace", "ReachTakeover", "ReachExpired", "ReachLateB"],
            props=["EventuallyActed"])
    # ------------------------------------------------- 47.0 ResolveScope.tla (hidden groups)
    for v in ("query", "announce", "regpeer", "spec"):
        add(f"RS-{v}", "ResolveScope", dict(Variant=S(v), Peers='{"p1", "p2"}', Keys='{"k1", "k2"}',
            MaxEvents=6),
            invs=["TypeOK", "ResolveEmitsNothing", "IncompleteIsHonestMiss", "ResolvesWhenComplete",
                  "ReachMiss", "ReachResolved", "ReachRoll"])
    # ------------------------------------------------- 47.0 ScopeUnlinkable.tla (H-R8 x H-R2)
    for v in ("roomid", "tagged", "norotate", "spec"):
        add(f"SU-{v}", "ScopeUnlinkable", dict(Variant=S(v)),
            invs=["Unlinkable", "RotatesWithKey", "DeviceKeysUnlinked", "ReachWorldsDiffer"])
    # ------------------------------------------------- 47.0 BlobPlane.tla (M-B, FILES_DESIGN Part 1)
    for v in ("askonce", "holdergone", "ladder", "timerstrike", "awaitstore", "dupadopt", "reasons", "spec"):
        add(f"BP-{v}", "BlobPlane", dict(Variant=S(v), Chunks="{1, 2}", PieceSilence=1, Windows=2,
            MaxNotYes=2, H=8),
            invs=["TypeOK", "NoChunkServedOutsideItsRowAudience", "OnlyOwnStoreEndsPull", "WaitNeverRefusal",
                  "EveryNonYesIsOneMiss", "ReceiveNeverAwaitsStore", "EveryVerifiedChunkAdoptedOnce",
                  "HonestAnsweringNotRetired", "PullProgressesWhileAnyHonestHolderAnswers",
                  "ReachMiss", "ReachWait", "ReachRevoked", "ReachComplete", "ReachDup"])
    # ------------------------------------------------- S-RECV Receive.tla (Step + Env)
    rc = dict(RefreshAfter=4, ServeMax=12, CheckRetry=20, RetryAfterFail=4, HoldMax=256, ReadMax=6,
              PushDelay=1, H=26)
    for v in ("shipped4531", "draft", "spec"):
        for hold in (True, False):
            add(f"SR-{v}-hold{int(hold)}", "Receive", dict(rc, Variant=S(v), Hold=B(hold)),
                invs=["TypeOK", "LoopNeverBlocks", "NoDeliveryPastRevocation", "RevocationStopsInFlight",
                      "InOrder", "HoldBounded", "NoWaitWithoutFailure", "NoCheckStarvation",
                      "ReachMiss", "ReachRevoked", "ReachPush", "ReachReplay", "ReachHeld", "ReachLost"])
    # ------------------------------------------------- S-TREE Tree.tla (Step + Env)
    for v in ("shipped4531", "spec"):
        add(f"ST-{v}", "Tree", dict(Variant=S(v), K=3, Latch=8, Admit=4, CapFrom=2, CapTo=40,
            LiftAfter=16, CeilStale=12, HoldDown=4, H=104),
            invs=["TypeOK", "NoRelayUnderHeldCap", "NoThrash", "RevocationStopsForwarding",
                  "HonestParentKept", "DeadParentLeft", "ReleaseBounded", "NoClosedRefusalAfterHold",
                  "ReachVerdict", "ReachShed", "ReachRevokedChild", "ReachFalseDenial", "ReachFail",
                  "ReachRelease", "ReachRoomRefusal"])
    # ------------------------------------------------- S-PATH LinkPath.tla (Step + Env)
    for v in ("shipped4531", "draft", "spec"):
        for name, setups in (("", "{2, 3, 4}"), ("slow", "{2, 6}")):
            add(f"SL{name}-{v}", "LinkPath", dict(Variant=S(v), RaceAfter=4, NoPath=20, Setups=setups, H=26),
                invs=["TypeOK", "AtMostOneLeg", "NoWastedLink", "StuckAlwaysRaced", "OneLegAtEnd",
                      "ReachTwoDials", "ReachStuck", "ReachLeg"])
    # ------------------------------------------------- S-FEED Feedback.tla (child side, Step + Env)
    for v in ("frame", "spec"):
        add(f"SF-{v}", "Feedback", dict(Variant=S(v), Overhead=45, H=6),
            invs=["TypeOK", "NoPhantomLoss", "ReachReport", "ReachLoss"])
    # ------------------------------------------------- S-LIVE Liveness.tla (Step + Env)
    for v in ("shipped4531", "seqonly", "spec"):
        add(f"SV-{v}", "Liveness", dict(Variant=S(v), MaxSeq=3, Epochs=2, SameNum=B(False), H=14),
            invs=["TypeOK", "ForgedMeansBadSignature", "NoOvertakenForward", "ExcuseNotWithheld",
                  "StampJudgedByTrueOrder", "ReachBehind", "ReachSilent", "ReachRoll"])
    # 47.0 keys: a roll may keep the epoch number (two minters at once)
    for v in ("spec", "keyname"):
        add(f"SVk-{v}", "Liveness", dict(Variant=S(v), MaxSeq=3, Epochs=3, SameNum=B(True), H=16),
            invs=["TypeOK", "ForgedMeansBadSignature", "NoOvertakenForward", "ExcuseNotWithheld",
                  "StampJudgedByTrueOrder", "ReachBehind", "ReachSilent", "ReachRoll", "ReachSameNumberRoll"])
    # ------------------------------------------------- S-ENV Envelope.tla (Step + Env)
    for v in ("shipped4531", "cutthrough", "spec"):
        add(f"SN-{v}", "EnvelopeCost", dict(Variant=S(v), Hdr=56, Sig=72, Mtu=402, Lens="{60, 1200}",
            Paths='{"own", "forwarded"}', MaxUnits=2),
            invs=["TypeOK", "ChargedIsWire", "NoUnverifiedForward", "GenuineNotDropped",
                  "ReachForwardedPath", "ReachFragmented", "ReachForge", "ReachForward"])
    # ------------------------------------------------- S-HOLD Hold.tla (Step + Env)
    for v in ("onionexit", "saf", "lxmf", "spec"):
        add(f"SH-{v}", "Hold", dict(Variant=S(v), Cap=2, MaxDep=4, DrainBy=3),
            invs=["TypeOK", "NeverTrims", "NoLiveHeld", "GrantGated", "RevocationStopsDeposits",
                  "DeliveredMeansFetched", "DrainOnWake", "InOrderDrain",
                  "ReachFull", "ReachLiveOffered", "ReachStranger", "ReachRevoked", "ReachWake"])
    # ------------------------------------------------- S-CLASS Classes.tla (pure function + reach pairs)
    for rule in ("asspecified", "fixed"):
        add(f"SC-{rule}", "Classes", dict(LabelRule=S(rule)),
            invs=["TypeOK", "OrdersAgree", "Pairs", "LabelNamesFamily", "ReachBothLists", "ReachQuirk"])
    # ------------------------------------------------- 46.0: DirectStanding.tla (P-PATH, direct path)
    for v in ("shipped4531", "spec"):
        add(f"SD-{v}", "DirectStanding", dict(Variant=S(v), H=8, Base=1, MaxBack=4),
            invs=["TypeOK", "RetryOffBeforeRetire", "NoReproposeWithheld", "ReachRetired"])
    # 47.0: the transport's background retry is removed; the policy core owns retries
    for v in ("waitbackoff", "acceptlate", "coreowns"):
        add(f"SD-{v}", "DirectStanding", dict(Variant=S(v), H=10, Base=1, MaxBack=4),
            invs=["TypeOK", "RetryOffBeforeRetire", "NoReproposeWithheld", "WaitNotBackedOffAsRefusal",
                  "ReachRetired", "ReachNotYet", "ReachRefusedTwice", "ReachLateAccept"])
    # ------------------------------------------------- 46.0: Receive with several checks in flight
    # reads up to 2 s (8 ticks), the lost-check bound 1 s; the store may hold several reads at once
    for v in ("newest", "spec"):
        add(f"SRm-{v}", "Receive", dict(rc, Variant=S(v), Hold=B(True), ReadMax=8, H=34),
            invs=["TypeOK", "NoCheckStarvation", "NoDeliveryPastRevocation", "InOrder",
                  "ReachLost", "ReachRevoked", "ReachReplay"])
    # ------------------------------------------------- Envelope.tla: P1 as a link encoding (CC 4.4)
    # the seq rule: one stream (no handle question), a wrap at 8, 10 chunks
    for v in ("lowbits", "nearest", "spec"):
        add(f"SX-seq-{v}", "Envelope", dict(Variant=S(v), K=3, StaleT=2, Reorder=1, FullEvery=3, MaxSeq=10,
            H=12, Streams="{1}"),
            invs=["TypeOK", "RebuildIsIdentity", "NonceNeverReused", "FullHeaderAlwaysAccepted",
                  "ReachWrap", "ReachReorder", "ReachLongLoss", "ReachFull", "ReachRoll"])
    # the handle: two streams, three chunks each (no wrap)
    for v in ("arrival", "spec"):
        add(f"SX-handle-{v}", "Envelope", dict(Variant=S(v), K=3, StaleT=2, Reorder=1, FullEvery=3, MaxSeq=3,
            H=7, Streams="{1, 2}"),
            invs=["TypeOK", "RebuildIsIdentity", "NoGuess", "FullHeaderAlwaysAccepted",
                  "ReachUnresolved", "ReachFull"])
    # ------------------------------------------------- 46.0: ShedLiveness.tla (a shed child's view)
    sl = dict(ShedAt=4, Grace=20, Suspect=6, Down=20, Life=10, H=44)
    for v in ("coded", "grace", "prehold"):
        for b in (16, 20, 21, 24):
            add(f"SS-{v}-b{b}", "ShedLiveness", dict(sl, Variant=S(v), Bound=b, IdleAware=B(True)),
                invs=["TypeOK", "DeadDetectedWithin"] + (["NoFalseDeathAfterShed", "ReachShedLong",
                      "ReachGapPastLife", "ReachDeath"] if b == 21 else []))
    # the pre-47 silence rule (no idle awareness), as the contrast
    add("SS-coded-b21-silence", "ShedLiveness", dict(sl, Variant=S("coded"), Bound=21, IdleAware=B(False)),
        invs=["TypeOK", "DeadDetectedWithin", "NoFalseDeathAfterShed"])
    # ------------------------------------------------- Route.tla (relay accept order, exit, anonymous)
    for v in ("shipped", "spec"):
        add(f"RA-{v}", "Route", dict(Variant=S(v), HoldCap=1, RateCap=2, ExitCap=2, MaxPkts=5),
            invs=["TypeOK", "ResendAfterHold", "ReplayRefused", "RatesBeforeDecap", "ExitNeverTrims",
                  "ExitHoldsNothing", "RefusalsCounted", "NoMailboxIn46", "AnonymousNeverRelays",
                  "ReachResend", "ReachReplay", "ReachFlood", "ReachExitBusy", "ReachFinal",
                  "ReachRefusal", "ReachMailbox", "ReachAnonymous"])
    # ------------------------------------------------- RouteWalk.tla (the walk, the floor, who relays)
    for v in ("deal", "transitkey", "walk"):
        for pop in ("full", "large"):
            add(f"RW-{v}-{pop}", "RouteWalk", dict(Variant=S(v), Pop=S(pop), Periods=3, MaxSends=5),
                invs=["TypeOK", "OneRelayPerOwner", "NeverTheSender", "NoInvalidHopKeyPlaced", "NoUnownedRelay",
                      "GuardFromOwnContacts", "GuardSticky", "Hop2OutsideRooms", "NoReuseAcrossPeriods",
                      "ReachGuardUpAcrossRoll", "ReachRoll", "ReachRouted", "ReachUnavailable", "ReachSeatLastResort"])
    for pop in ("seat+2", "seat+3in"):
        add(f"RW-walk-{pop}", "RouteWalk", dict(Variant=S("walk"), Pop=S(pop), Periods=2, MaxSends=4),
            invs=["TypeOK", "ReachRouted", "ReachUnavailable"])
    # ------------------------------------------------- RouteProbe.tla, RoutePublish.tla
    for v in ("echo", "returnh3", "cover"):
        add(f"RP-{v}", "RouteProbe", dict(Variant=S(v), Relays='{"a", "b", "c"}', Guard=S("g"), Periods=2),
            invs=["TypeOK", "NoRelayBothEnds", "OnlyGuardSeesSource", "ReachProbed", "ReachExitKnowsDst"])
    for v in ("fireforget", "sameroute", "spec"):
        add(f"RU-{v}", "RoutePublish", dict(Variant=S(v), MaxTries=3, AckWait=2, Bound=8,
            Routes='{"r1", "r2", "r3"}', H=9),
            invs=["TypeOK", "PublishDelivers", "SenderLearns", "ToldTruthfully", "RetriesBounded",
                  "FreshRoutePerRetry", "ReachLoss", "ReachRetry"])
    # ------------------------------------------------- 46.0: LinkPath with RACE_AFTER_IN_FLIGHT 500 ms
    for v in ("draft", "spec"):
        for ra in (2, 4):
            for name, setups in (("lo", "{1, 2}"), ("ph", "{2, 3, 4}")):
                add(f"SL2-{v}-ra{ra}-{name}", "LinkPath", dict(Variant=S(v), RaceAfter=ra, NoPath=20, Setups=setups, H=26),
                    invs=["TypeOK", "LegsUpWithin1s", "NoWastedLink", "ReachStuck"])
    # ------------------------------------------------- 47.0: RowCarrier.tla (ceg-row/2 carried as received)
    for v in ("reencode", "wrap", "firstwins", "detached", "spec"):
        add(f"RC-{v}", "RowCarrier", dict(Variant=S(v), Frags=2, MaxSends=2),
            invs=["TypeOK", "BytesUnchanged", "NoSecondSignature", "DedupByIdNeverDropsADifferentHeaderSilently",
                  "DisclosureTravelsWithItsStatement", "ReachRelayed", "ReachVariantHeader", "ReachDup",
                  "ReachDisclosure"])
    # ------------------------------------------------- 47.0: Replication.tla (replicate.rs, s47/replicate e445fd74)
    rx = dict(Readv=3, Retry=2, MaxBack=4, MaxRetries=2, WaitTimes=3, H=20)
    rx_core = ["TypeOK", "NoRowSentOutsideItsAudience", "NoRefusalBookedForAWait", "EveryWaitingIsRetried",
               "NoUnsolicitedApply", "EveryAdvertisedRowEventuallyArrivesOrIsRefused", "NoAdvertisedRowAbandoned",
               "ReachRowSent", "ReachNarrowed", "ReachWaiting", "ReachUnsolicited", "ReachLinkDown"]
    for v in ("code", "giveupwait", "bookwait", "applyany", "derive", "spec"):
        for loss in (1, 3):
            add(f"RX-core-{v}-loss{loss}", "Replication", dict(rx, Variant=S(v), Cfg=S("core"), MaxLoss=loss,
                RetryCap=2, MaxOwed=3), invs=rx_core)
    for v in ("code", "spec"):
        add(f"RX-stall-{v}", "Replication", dict(rx, Variant=S(v), Cfg=S("stall"), MaxLoss=0, RetryCap=1, MaxOwed=3),
            invs=["TypeOK", "AdvertisingNeverStalls", "ReachRetrySetFull"])
        add(f"RX-owed-{v}", "Replication", dict(rx, Variant=S(v), Cfg=S("owed"), MaxLoss=0, RetryCap=2, MaxOwed=1),
            invs=["TypeOK", "FirstWantsNotStarved", "ReachWaiting"])
    # ------------------------------------------------- 47.0: Dialer.tla (src/mesh/dialer.rs, s47/link 1eae6530)
    for rule in ("code", "linkid", "rawguard", "spec", "bypass"):
        add(f"DL-{rule}", "Dialer", dict(Rule=S(rule), Grace=2, Backoff=2, MaxDials=2, H=6),
            invs=["TypeOK", "BothEndsKeepTheSameLink", "NoMutualDuplicateClose", "NoDialWithRawLink",
                  "BackoffNotBypassed", "AtMostOneLinkPerPeer", "ReachDuplicate", "ReachSameDialler", "ReachAnnounce"])
    # ------------------------------------------------- 47.0: LinkBringUp.tla (peer.rs, s47/peer e2811beb)
    for v in ("anyroute", "deliverearly", "attrkeyed", "secondhello", "spec"):
        add(f"LB-{v}", "LinkBringUp", dict(Variant=S(v), MaxRows=2),
            invs=["TypeOK", "NoFrameDeliveredBeforeAttributed", "NoLinkKeyedToAnotherNodesRoute",
                  "AttributionMatchesTheKeyHolder", "NoRowFrameLostAtFirstContact", "SecondPlainHelloRefused",
                  "NoSecondHelloApplied", "EveryHonestFirstContactAttributes",
                  "ReachRequestUnattributed", "ReachHelloWithX", "ReachFirstContact", "ReachSecondHello", "ReachStrayRow"])
    # ------------------------------------------------- 47.0: RequestDoor.tla (request.rs, s47/wire a8aad4c0)
    for v in ("code", "verifyfirst", "busybadproof", "spec"):
        add(f"RQ-{v}", "RequestDoor", dict(Variant=S(v), PerKey=2, PerLink=3, MaxPending=2, MaxReqs=5),
            invs=["TypeOK", "VerifierNotCalledForRefused", "ForgedGetsNoAnswerButBusy", "ForgedGetsNoResponse",
                  "PendingIdNeverReplaced",
                  "TablesBounded", "RefusedStillCostsBudget", "HonestNotStarvedByForgery",
                  "ReachRefusedEarly", "ReachForged", "ReachForgedWithHRecord"])
