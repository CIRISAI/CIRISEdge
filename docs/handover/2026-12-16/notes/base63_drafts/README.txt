base63 drafts, saved 2026-12-16, about 16:05 local time.
Worktree ~/edge-wt-1131, branch build/persist-63.1, HEAD f9dacc61 (local only, never pushed; patches in worktree/commits).
Persist pin 36b5bc72 (unreleased 63.1). NOTHING below is committed. No fix below has ever been compiled or run.
All patch scripts assert that each anchor occurs exactly once.

STATE OF THE WORKTREE (left as it is; copy in worktree/)
  Tests only, for the baseline WITHOUT any fix: stubbed receipt_tests.rs, live_two_devices.rs, live_holders.rs helpers,
  live_voice.rs correction, own_key made pub(super) in persist/blobs.rs. It compiles (rooms-mls feature set).
  To go on: replace src/mesh/wire/blob/receipt_tests.rs by patches/receipt_tests.rs once pull_patch and blob_patch are in.

BASELINE RESULT WITHOUT THE FIX (logs/b4a.log): 6 passed, 15 failed
  - 11 receipt_tests fail for the fault they describe: e.g. sender_no_receipt at 120000..125002 ms, another file held up
    119904 ms, owed pulls stay at 1 of 7, a 2nd holder never asked. Check a_busy_store_... (0 questions) separately.
  - a_private_rooms_file_reaches_the_senders_second_device_and_the_other_member fails in MY FIXTURE:
    live_two_devices.rs:131 "the sender keeps its file: Unavailable(manifest_refused)". Says nothing about #1153.
  - 3 voice tests turn red once the binding is authored by the voice, as Server's node signs it. Not analysed.
    LEAD TO BE TOLD BEFORE ANY CODE CHANGE:
      voice_key_a_second_devices_receipt_counts_once_its_occurrence_arrives   live_voice.rs:1939 Wait(OwnReceiptPending), want Go
      voice_key_a_second_devices_receipt_lets_a_member_pull_the_file          same line, same answer
      voice_key_a_grant_signed_by_an_added_room_key_concludes_only_citing_its_seating
                                                                              live_voice.rs:1056 voice pass names another room key
  - logs/b4b.log is a SNAPSHOT of the unopened_ run, which was still running. All 4 chunked cases fail in the same fixture
    (manifest_refused), so the 3 MB case is NOT reproduced yet. One-blob cases had no verdict. Final log:
    <scratch>/base63/b4b.log (lost if /tmp is cleared).

ORDER (the lead's), one commit each
  0. Fix the fixture (manifest_refused in live_two_devices.rs), so the 3 MB case can be judged.
  1. #1153 wake: python3 wake_patch.py test   -> run the node test, must FAIL
                 python3 wake_patch.py fix    -> must pass; then Server's 200 KB and 3 MB in all forced orders (unopened_*)
     Shared::store_moved() called by both paths, table as its comment, 500 ms limit in the blob plane, one mark in the inbox.
     Node test: node_a_file_whose_row_comes_by_replication_is_fetched_without_a_host_call
     The last-change and no-files tests are expected to pass on the old code too.
  2. Early scan: python3 early_patch.py <worktree root>   message: patches/msg_early
     Adds tests and code together; see node_a_file_that_comes_just_after_a_scan_does_not_wait_for_the_next fail with 1 alone.
     Family read from facts the session already decodes; a seat decodes nothing and takes no early scan.
  3. Own writes (accord rows, own receipts, MLS rows): python3 wrote_patch.py <root> test, then fix
     Owed still: an MLS test with the blob plane on, and an idle test of a whole node (zero store reads).
  4. new4's second fault: pull_patch.py <pull.rs>, blob_patch.py <wire/blob.rs>, receipt_tests.rs. Separate commits if
     separable. Needs `pub use blobs::{BLOB_ROW_NOT_A_FILE, HOLDERS_NO_MANIFEST};` in src/store_port/persist.rs.
     Does not change the 120 s deadline.
  5. Hello rows: python3 hello_patch.py <root> test, then fix. Last of the #1153 series. Applies on top of 1-3;
     not tried on top of 4. One wake per 3 s for the whole node, trailing wake kept.
  6. CIRISEdge#1154 hold_owed: hold_owed_plan.txt, no code yet.
  Own commits besides: the voice test correction (voice_patch.py, already in the worktree) after the lead has seen the 3 red
  tests; gate_patch.py (two gate tests for Persist); BlobEvent::ReceiptToSign.sha = the manifest's digest, with a test
  (not drafted).
  The three holders_... tests: run on the Persist sha that has the Kernel release, not on 2fbfde20.

CHECKED: 1+2+3+5 apply together on HEAD, and 1+2+3 with blob_patch on top, in a dry copy. Not compiled.
wake_patch.py, voice_patch.py, stub_base.py and apply_tests.sh hold absolute paths; apply_tests.sh reads from the scratch dir.
After adding tokens: python3 -I tools/token_list.py, then `check`. cargo fmt before each commit. Both lanes and lint at the end.

RULES THAT STAY: no push, tag or PR; no --no-verify; no stash; every cargo command through cargo_guard.sh; one target.
