----------------------------- MODULE SessionLoop -----------------------------
(* The loop of one replication session (src/mesh/driver.rs, `Driver::run`):
   which of the things that are ready gets the next turn. Replication.tla and
   ReplicationLink.tla take a send as done the moment it is decided; here an
   answer waits in the outbox until the loop hands it to the link, and the
   peer asks again for as long as nothing has come.

   A turn handles ONE thing. The peer may put its next frame in the queue
   during any turn (`Ask`): a store slower than the peer's requests.

   Variant:
     "frames"  47.7.0 and 47.7.1: the peer's frames, then the sends, then the
               timers and changes, then the walk's next page
     "sends"   47.6.3: the sends, the frames, the timers, and a walk that is
               followed to its end inside one turn (not modelled: its page
               here is the last thing, as in 47.7.0)
     "turns"   what fits goes out before each turn; the frames come first for
               at most RUN frames, then the timers and changes have turns
               between frames until none is due; a page that has waited PAGE
               frames has a turn too
   Flood: the peer has frames of its own to send without end (a first fill),
   whether or not it gets what it asked for.                              *)
EXTENDS Integers

CONSTANTS Variant, Flood, CAP, OUT, RUN, PAGE

VARIABLES inq,      \* frames of the peer waiting in the session's queue
          outq,     \* answers decided and not yet with the link
          got,      \* the peer holds what it asked for
          timer,    \* a timer or a store change is due
          page,     \* a page (the walk's, or new rows) is due
          run,      \* frames taken since the timers last had nothing due
          lastFrame,\* the last turn was a frame
          waited    \* turns taken while a page was due
vars == <<inq, outq, got, timer, page, run, lastFrame, waited>>

Min(a, b) == IF a < b THEN a ELSE b

Init == /\ inq = 1 /\ outq = 0 /\ got = FALSE
        /\ timer = FALSE /\ page = TRUE
        /\ run = 0 /\ lastFrame = FALSE /\ waited = 0

\* ------------------------------------------------------------- environment
Ask == /\ inq < CAP /\ (Flood \/ ~got)
       /\ inq' = inq + 1
       /\ UNCHANGED <<outq, got, timer, page, run, lastFrame, waited>>
TimerDue == /\ ~timer /\ timer' = TRUE
            /\ UNCHANGED <<inq, outq, got, page, run, lastFrame, waited>>
NewRow == /\ ~page /\ page' = TRUE /\ waited' = 0
          /\ UNCHANGED <<inq, outq, got, timer, run, lastFrame>>

\* ------------------------------------------------------------------- turns
TakeFrame(o) ==
  /\ inq' = inq - 1
  /\ outq' = Min(o + 1, OUT)
  /\ waited' = IF page THEN Min(waited + 1, PAGE) ELSE 0
  /\ lastFrame' = TRUE
  /\ UNCHANGED <<timer, page>>
RunTimer(o) == /\ timer' = FALSE /\ outq' = o /\ lastFrame' = FALSE
               /\ UNCHANGED <<inq, page, waited>>
RunPage(o) == /\ page' = FALSE /\ waited' = 0 /\ outq' = o /\ lastFrame' = FALSE
              /\ UNCHANGED <<inq, timer>>
SendOne == /\ outq' = outq - 1 /\ got' = TRUE /\ lastFrame' = FALSE
           /\ UNCHANGED <<inq, timer, page, waited>>

FramesFirst ==
  \/ inq > 0 /\ TakeFrame(outq) /\ UNCHANGED <<got, run>>
  \/ inq = 0 /\ outq > 0 /\ SendOne /\ UNCHANGED run
  \/ inq = 0 /\ outq = 0 /\ timer /\ RunTimer(outq) /\ UNCHANGED <<got, run>>
  \/ inq = 0 /\ outq = 0 /\ ~timer /\ page /\ RunPage(outq) /\ UNCHANGED <<got, run>>

SendsFirst ==
  \/ outq > 0 /\ SendOne /\ UNCHANGED run
  \/ outq = 0 /\ inq > 0 /\ TakeFrame(outq) /\ UNCHANGED <<got, run>>
  \/ outq = 0 /\ inq = 0 /\ timer /\ RunTimer(outq) /\ UNCHANGED <<got, run>>
  \/ outq = 0 /\ inq = 0 /\ ~timer /\ page /\ RunPage(outq) /\ UNCHANGED <<got, run>>

\* What fits is out before the turn: the outbox starts empty. A page that has
\* waited its time goes before the timers, which may always have one more due.
OthersFirst == lastFrame /\ run >= RUN
PageOwed == page /\ waited >= PAGE
Look == inq = 0 \/ OthersFirst
Turns ==
  /\ got' = (got \/ outq > 0)
  /\ \/ /\ inq > 0 /\ ~OthersFirst
        /\ TakeFrame(0) /\ run' = Min(run + 1, RUN)
     \/ /\ Look /\ timer /\ ~PageOwed
        /\ timer' = FALSE /\ outq' = 0 /\ lastFrame' = FALSE
        /\ waited' = IF page THEN Min(waited + 1, PAGE) ELSE 0
        /\ run' = IF OthersFirst THEN run ELSE 0
        /\ UNCHANGED <<inq, page>>
     \/ /\ Look /\ (PageOwed \/ (page /\ ~timer /\ inq = 0))
        /\ RunPage(0) /\ run' = IF OthersFirst THEN run ELSE 0
     \/ /\ OthersFirst /\ inq > 0 /\ ~timer /\ ~PageOwed
        /\ TakeFrame(0) /\ run' = 1
     \/ /\ inq = 0 /\ ~timer /\ ~page /\ outq > 0
        /\ outq' = 0 /\ lastFrame' = FALSE /\ run' = 0
        /\ UNCHANGED <<inq, timer, page, waited>>

Turn == CASE Variant = "frames" -> FramesFirst
          [] Variant = "sends"  -> SendsFirst
          [] Variant = "turns"  -> Turns

Next == Ask \/ TimerDue \/ NewRow \/ Turn
Spec == Init /\ [][Next]_vars /\ WF_vars(Turn)

\* -------------------------------------------------------------- properties
TypeOK == /\ inq \in 0..CAP /\ outq \in 0..OUT /\ run \in 0..RUN /\ waited \in 0..PAGE
AnswersLeave == (outq > 0) ~> got
TimersRun == timer ~> ~timer
PagesRun == page ~> ~page
FramesRun == (inq = CAP) ~> (inq < CAP)
==============================================================================
