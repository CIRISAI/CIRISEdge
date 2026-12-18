//! The CC formal models' named MLS cases (`vectors/cc_formal`, see its
//! `PROVENANCE`), each mapped to the edge witness that shows it.
//!
//! The models are TLA+ (`formal/mls_commit`) and an enumeration
//! (`formal/leaf_vouch`), not byte vectors, so nothing here replays them.
//! What this file holds edge to is the list: every named case the models
//! reach is either shown by a named edge test, owed by a named work item of
//! the 47.5 plan, or a case of the model alone (an attack the rule bounds, a
//! plant, a property). A case CC adds that is in no list fails the run, and
//! a named test that no longer exists fails it too. Which artifact is the
//! conformance target is open (CIRISAI/CIRISConstitution#280, Q9).

use sha2::{Digest, Sha256};

const RUNS: &str = include_str!("vectors/cc_formal/mls_commit_runs.tsv");
const RULE: &str = include_str!("vectors/cc_formal/mls_commit_RULE.md");
const LEAF_VOUCH: &str = include_str!("vectors/cc_formal/leaf_vouch_expected.tsv");

/// The sources the named edge tests live in, by the path a mapping names.
const SOURCES: &[(&str, &str)] = &[
    ("rooms/mls/leaf.rs", include_str!("leaf.rs")),
    ("rooms/mls/branch_tests.rs", include_str!("branch_tests.rs")),
    ("rooms/mls/group.rs", include_str!("group.rs")),
    (
        "mesh/wire/mls_tests.rs",
        include_str!("../../mesh/wire/mls_tests.rs"),
    ),
    (
        "mesh/wire/mls_ends_tests.rs",
        include_str!("../../mesh/wire/mls_ends_tests.rs"),
    ),
    (
        "store_port/persist/live_mls.rs",
        include_str!("../../store_port/persist/live_mls.rs"),
    ),
];

/// Where a named case is shown.
#[derive(Debug, Clone, Copy)]
enum By {
    /// An edge test: the source file and the test's name.
    Edge(&'static str, &'static str),
    /// Owed by this work item of the 47.5 plan.
    Owed(&'static str),
    /// A case of the model alone, and why edge has nothing to show for it.
    Model(&'static str),
}

const ATTACK: &str = "an attack the rule bounds; the door's own refusals are the edge witnesses";

/// `formal/mls_commit/runs.tsv`, by configuration.
const MLS_COMMIT: &[(&str, By)] = &[
    (
        "MlsCommit_all",
        By::Model("the model closes; each invariant is its own row"),
    ),
    (
        "MlsCommit_skip_removal",
        By::Edge(
            "rooms/mls/branch_tests.rs",
            "no_call_key_while_a_removal_is_pending_at_the_epochs_head",
        ),
    ),
    (
        "MlsCommit_rank_by_arrival",
        By::Edge(
            "rooms/mls/branch_tests.rs",
            "arrival_order_does_not_decide_a_fork",
        ),
    ),
    (
        "MlsCommit_rank_by_instant",
        By::Edge("rooms/mls/branch_tests.rs", "no_instant_decides_a_fork"),
    ),
    (
        "MlsCommit_rank_by_digest",
        By::Model(
            "persist's standing (the Kernel's commit head) reads no digest; edge ranks nothing",
        ),
    ),
    ("MlsCommit_join_reads_prev_only", By::Model("the Kernel's commit head and welcome_starts, read through persist; edge re-implements neither (CIRISAI/CIRISConstitution#280 Q9)")),
    ("MlsCommit_key_from_held", By::Owed("W7")),
    (
        "MlsCommit_W_TwoBranches",
        By::Edge(
            "store_port/persist/live_mls.rs",
            "persist_adapter_two_commits_on_one_prev_are_a_fork_until_named",
        ),
    ),
    (
        "MlsCommit_W_Decided",
        By::Edge(
            "mesh/wire/mls_tests.rs",
            "wire_a_fork_is_decided_by_the_next_commit_naming_both_and_the_other_branch_follows_it",
        ),
    ),
    ("MlsCommit_W_KeyOnFork", By::Owed("W7")),
    (
        "MlsCommit_names_need_not_stand",
        By::Model("persist's standing (the Kernel's lineage reading); edge states trees only"),
    ),
];

/// `formal/leaf_vouch/leaf_vouch_expected.tsv`, the witnesses, by name.
const LEAF_VOUCH_WITNESSES: &[(&str, By)] = &[
    ("door: accepted_under_a_person_key", By::Edge("store_port/persist/live_mls.rs", "store_door_reads_a_persons_vouch_through_persist_and_verify")),
    (
        "door: accepted_under_a_agent_key",
        By::Edge(
            "store_port/persist/live_mls.rs",
            "mls_rows_an_agent_key_names_no_voice_and_speaks_for_itself",
        ),
    ),
    ("door: accepted_under_a_room_key", By::Edge("rooms/mls/leaf.rs", "verifys_leaf_door_cases_pass_edges_door")),
    ("door: accepted_at_a_call_group", By::Edge("rooms/mls/leaf.rs", "a_vouch_for_the_room_covers_its_call_groups")),
    ("door: accepted_with_1_digests", By::Edge("rooms/mls/leaf.rs", "verifys_leaf_door_cases_pass_edges_door")),
    ("door: accepted_with_8_digests", By::Edge("rooms/mls/leaf.rs", "verifys_leaf_door_cases_pass_edges_door")),
    ("door: accepted_with_32_digests", By::Model("no 32-entry presentation is in Verify's vectors; the door reads entries alike for any padded length, and edge places one-entry vouches (CC #280 Q6)")),
    ("door: accepted_with_a_shorter_term", By::Edge("mesh/wire/mls_ends_tests.rs", "ends_a_shorter_term_is_accepted_at_the_door_and_at_a_renewal")),
    ("life: the_device_joins_the_chat_group", By::Edge("mesh/wire/mls_tests.rs", "wire_a_founder_adds_a_joiner_who_opens_its_welcome_and_both_hold_one_epoch")),
    ("life: the_same_leaf_and_vouch_join_a_call_group", By::Owed("W6")),
    ("life: a_call_group_with_a_random_id_is_refused", By::Edge("rooms/mls/leaf.rs", "a_group_whose_id_is_not_the_vouched_rooms_is_refused_as_of_no_room")),
    ("life: a_renewal_installs_a_fresh_leaf_key_by_one_update", By::Edge("mesh/wire/mls_tests.rs", "wire_a_vouch_is_renewed_at_half_term_by_an_update")),
    ("life: a_lapsed_leafs_application_message_is_refused", By::Model("edge sends no MLS application message and refuses every frame that is not a Commit (`check_commit_frame`)")),
    ("life: offline_past_the_end_then_back_by_its_own_update", By::Edge("mesh/wire/mls_ends_tests.rs", "ends_a_device_back_after_its_vouchs_end_renews_by_its_own_update")),
    ("life: members_remove_a_leaf_that_stays_lapsed", By::Edge("mesh/wire/mls_ends_tests.rs", "ends_a_lapsed_leaf_is_removed_at_its_end_and_its_device_comes_back_by_an_add")),
    ("life: a_live_leaf_is_not_removed_as_lapsed", By::Edge("mesh/wire/mls_ends_tests.rs", "ends_a_lapsed_leaf_is_removed_at_its_end_and_its_device_comes_back_by_an_add")),
    ("life: after_a_removal_the_device_comes_back_by_another_members_add", By::Edge("mesh/wire/mls_ends_tests.rs", "ends_a_lapsed_leaf_is_removed_at_its_end_and_its_device_comes_back_by_an_add")),
    ("life: the_thief_copies_a_leaf_key", By::Model(ATTACK)),
    ("life: the_lifted_key_is_taken_while_its_vouch_runs", By::Model(ATTACK)),
    ("life: the_lifted_key_is_taken_on_the_last_tick_of_the_term", By::Model(ATTACK)),
    ("life: the_lifted_key_is_refused_once_its_vouch_ended", By::Edge("rooms/mls/leaf.rs", "an_add_with_an_ended_vouch_is_leaf_vouch_ended")),
    ("life: the_thiefs_update_from_the_lapsed_leaf_is_refused", By::Edge("rooms/mls/leaf.rs", "a_lapsed_committers_plain_commit_is_refused")),
    ("life: the_thief_updates_the_leaf_in_place_while_its_vouch_runs", By::Model(ATTACK)),
    ("life: beside_the_devices_newer_leaf_the_lifted_key_is_added_under_its_old_vouch", By::Model(ATTACK)),
    ("life: a_withdrawn_vouch_refuses_the_lifted_key_before_its_end", By::Edge("rooms/mls/leaf.rs", "a_withdrawn_vouch_has_ended")),
    ("life: the_thief_vouches_the_copied_key_as_its_own_leaf_in_its_own_room", By::Model(ATTACK)),
    ("padding: more_than_32_rooms_is_more_than_one_row", By::Edge("store_port/persist/live_mls.rs", "persist_adapter_a_vouch_over_32_rooms_or_30_days_is_not_drafted")),
    ("life: a_renewal_takes_a_shorter_term", By::Edge("mesh/wire/mls_ends_tests.rs", "ends_a_shorter_term_is_accepted_at_the_door_and_at_a_renewal")),
    ("life: a_withdrawn_leaf_signs_no_update", By::Model("the model's other reading (`withdrawn_may_replace` off); CC 5.1 lets a Commit stand whose tree no longer carries the withdrawn vouch's leaf, which is the row below")),
    ("life: a_withdrawn_leaf_is_replaced_by_its_own_update", By::Edge("mesh/wire/mls_ends_tests.rs", "ends_an_update_that_replaces_a_withdrawn_leaf_is_applied")),
    ("life: a_vouch_over_the_cap_is_refused", By::Edge("store_port/persist/live_mls.rs", "persist_adapter_a_vouch_over_32_rooms_or_30_days_is_not_drafted")),
    ("life: a_vouch_without_an_end_is_refused", By::Model("edge cannot draft one: `LeafVouchDraft.valid_until_ms` is required, and Verify's door reads a row with no end as absent")),
    ("life: a_copied_key_whose_vouch_ended_signs_an_update_that_installs_the_thiefs_own_leaf", By::Model(ATTACK)),
];

fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn shown(by: By) -> Result<(), String> {
    match by {
        By::Edge(file, test) => {
            let src = SOURCES
                .iter()
                .find(|(f, _)| *f == file)
                .map(|(_, s)| *s)
                .ok_or_else(|| format!("{file} is not a listed source"))?;
            let sync = format!("fn {test}()");
            src.contains(&sync)
                .then_some(())
                .ok_or_else(|| format!("{file} has no test `{test}`"))
        }
        By::Owed(item) => item
            .starts_with('W')
            .then_some(())
            .ok_or_else(|| format!("{item} is not a work item")),
        By::Model(why) => (!why.is_empty())
            .then_some(())
            .ok_or_else(|| "a model case says why".to_owned()),
    }
}

/// Would catch: a fixture edited in the tree (it is copied unedited).
#[test]
fn the_vendored_cc_formal_cases_are_the_copied_bytes() {
    assert_eq!(
        sha(RUNS),
        "8200e7c6a1ba3aa66f473104efe05b868f33d4f142170201b5bb2ae73dde527b"
    );
    assert_eq!(
        sha(RULE),
        "b82103dbf586eab1e8b17917a22f67d00da1468e24b94ba9e1cc8bb140a35f26"
    );
    assert_eq!(
        sha(LEAF_VOUCH),
        "4ddb261a01a9978b57ae7e5514485a4f8185462e82a88a49d7dbd1834b50672f"
    );
}

/// Would catch: a commit-model configuration edge has no reading of, or a
/// named witness test that was renamed or deleted.
#[test]
fn every_mls_commit_run_is_shown_owed_or_the_models_alone() {
    let mut seen = Vec::new();
    for line in RUNS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cfg = line.split('\t').nth(1).expect("a configuration");
        let by = MLS_COMMIT
            .iter()
            .find(|(c, _)| *c == cfg)
            .unwrap_or_else(|| panic!("CC's run {cfg} is in no list"))
            .1;
        shown(by).unwrap_or_else(|e| panic!("{cfg}: {e}"));
        seen.push(cfg);
    }
    for (c, _) in MLS_COMMIT {
        assert!(seen.contains(c), "{c} is no longer one of CC's runs");
    }
}

/// Would catch: a leaf-vouch witness edge has no reading of, or a named
/// witness test that was renamed or deleted.
#[test]
fn every_leaf_vouch_witness_is_shown_owed_or_the_models_alone() {
    let mut seen = Vec::new();
    for line in LEAF_VOUCH.lines() {
        let mut f = line.split('\t');
        if f.next() != Some("witness") {
            continue;
        }
        let full = f.next().expect("a name");
        // A run's variant is named in brackets after the case.
        let name = full.split(" [").next().unwrap_or(full);
        let by = LEAF_VOUCH_WITNESSES
            .iter()
            .find(|(c, _)| *c == name)
            .unwrap_or_else(|| panic!("CC's witness {name} is in no list"))
            .1;
        shown(by).unwrap_or_else(|e| panic!("{name}: {e}"));
        seen.push(name);
    }
    for (c, _) in LEAF_VOUCH_WITNESSES {
        assert!(seen.contains(c), "{c} is no longer one of CC's witnesses");
    }
}
