//! The Kernel's start-rule fixture (kernel-v0.7.0, `mls_m13.json`; see
//! `vectors/kernel-0.7.0-mls_m13.PROVENANCE`) run through the store
//! double's one reading ([`super::model`]). The loader below only maps the
//! Kernel's model rows onto the double's; the rules are in `mls_model.rs`.
//! A case the loader cannot map is named and fails the run. At the pin this
//! is replaced by calling the Kernel's functions at persist's tag.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::model::{Head, Kind, Model, Read, Row, Seated};

const FIXTURE: &str = include_str!("vectors/kernel-0.7.0-mls_m13.json");

fn s(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn strs(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(s).collect())
        .unwrap_or_default()
}

fn gen_of(r: &Value) -> Option<u64> {
    r.get("mls")?.get("gen")?.as_u64()
}

/// One fixture row as a model row, or why it cannot be mapped.
fn row(r: &Value) -> Result<Row, String> {
    let id = r.get("id").and_then(s).ok_or("a row with no id")?;
    let signer = r.get("signer").and_then(s).unwrap_or_default();
    let names = strs(r.get("names"));
    let kind_name = r.get("kind").and_then(Value::as_str).unwrap_or("");
    let kind = match kind_name {
        "commit" => Kind::Commit {
            gen: gen_of(r).ok_or_else(|| format!("commit {id} states no gen"))?,
            group: format!(
                "gen{}:{}",
                gen_of(r).unwrap_or(0),
                r.get("call").map_or_else(String::new, Value::to_string)
            ),
            prev: r.get("prev").and_then(s),
            further: strs(r.get("further")),
            cites: strs(r.get("cites")),
            leaves: r
                .get("leaves")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(s).collect()),
            at: r.get("asserted_at").and_then(Value::as_u64).unwrap_or(0),
        },
        "welcome" => Kind::Welcome {
            sub: r
                .get("sub")
                .and_then(s)
                .ok_or_else(|| format!("welcome {id} has no sub"))?,
            cites: r
                .get("cites")
                .and_then(s)
                .ok_or_else(|| format!("welcome {id} cites nothing"))?,
        },
        "key_package" => Kind::KeyPackage,
        "leaf_vouch" => Kind::Vouch {
            leaf: signer.clone(),
            from: r
                .get("valid_from")
                .and_then(Value::as_u64)
                .ok_or("vouch with no valid_from")?,
            until: r
                .get("valid_until")
                .and_then(Value::as_u64)
                .ok_or("vouch with no valid_until")?,
        },
        "leaf_withdraw" => Kind::Withdraw {
            target: r
                .get("target")
                .and_then(s)
                .ok_or_else(|| format!("withdraw {id} has no target"))?,
        },
        "revoke" => Kind::Revoke {
            key: r
                .get("key")
                .and_then(s)
                .ok_or_else(|| format!("revoke {id} has no key"))?,
            ends: strs(r.get("tt")),
        },
        "accept" => Kind::Accept,
        "roster_head" | "offer" => gen_of(r).map_or(Kind::Other, |gen| Kind::RosterVersion { gen }),
        "proposal" => Kind::Other,
        other => return Err(format!("row {id} of kind {other:?}")),
    };
    Ok(Row {
        id,
        signer,
        names,
        kind,
    })
}

fn model(case: &Value) -> Result<Model, String> {
    let mut m = Model::default();
    for r in case
        .get("rows")
        .and_then(Value::as_array)
        .ok_or("no rows")?
    {
        m.add(row(r)?);
    }
    if let Some(by) = case.get("seat_by").filter(|v| !v.is_null()) {
        if by.as_object().is_some_and(|o| {
            o.values().any(|v| {
                v.as_object()
                    .is_some_and(|i| i.values().any(|x| !x.is_null()))
            })
        }) {
            return Err("seat_by names an acceptance row: not mapped".into());
        }
    }
    if let Some(seated) = case.get("seated").and_then(Value::as_object) {
        for (c, v) in seated {
            let st = match v.as_array().map(Vec::as_slice) {
                Some([w, x]) if w.as_str() == Some("wait") => {
                    Seated::Wait(s(x).ok_or("wait on what")?)
                }
                Some(keys) => Seated::Keys(keys.iter().filter_map(s).collect()),
                None => return Err(format!("seated[{c}] is not a list")),
            };
            m.seated.insert(c.clone(), st);
        }
    }
    Ok(m)
}

fn me_of(case: &Value) -> BTreeSet<String> {
    strs(case.get("me")).into_iter().collect()
}

fn read_bool(v: &Value) -> Option<Read<bool>> {
    match v {
        Value::Bool(b) => Some(Read::Answer(*b)),
        Value::Array(a) if a.len() == 2 && a[0] == "wait" => s(&a[1]).map(Read::Wait),
        _ => None,
    }
}

fn head_of(v: &Value) -> Option<Head> {
    let a = v.as_array()?;
    match a.first()?.as_str()? {
        "one" => s(a.get(1)?).map(Head::One),
        "fork" => Some(Head::Fork(strs(a.get(1)).into_iter().collect())),
        "empty" => Some(Head::Empty),
        "wait" => s(a.get(1)?).map(Head::Wait),
        _ => None,
    }
}

/// One case's differences from the Kernel's answers, or why it cannot be run.
fn run(list: &str, case: &Value) -> Result<Vec<String>, String> {
    let m = model(case)?;
    let me = me_of(case);
    let mut diff = Vec::new();
    if let Some(want) = case.get("starts").filter(|v| !v.is_null()) {
        let want: BTreeSet<String> = strs(Some(want)).into_iter().collect();
        let got = m.starts(&me);
        if got != want {
            diff.push(format!("starts: got {got:?}, the Kernel {want:?}"));
        }
    }
    let want = case.get("want").ok_or("no want")?;
    match list {
        "welcome" => {
            let w = case.get("welcome").and_then(s).ok_or("no welcome")?;
            let want = read_bool(want).ok_or("welcome want unreadable")?;
            let got = m.welcome_counts(&w);
            if got != want {
                diff.push(format!(
                    "welcome_counts({w}): got {got:?}, the Kernel {want:?}"
                ));
            }
        }
        "standing" => {
            let c = case.get("commit").and_then(s).ok_or("no commit")?;
            let want = read_bool(want).ok_or("standing want unreadable")?;
            let got = m.stands(&c, &me);
            if got != want {
                diff.push(format!("stands({c}): got {got:?}, the Kernel {want:?}"));
            }
        }
        "heads" => {
            let ids = strs(case.get("commits"));
            let want = head_of(want).ok_or("head want unreadable")?;
            let got = m.head(&ids, &me);
            if got != want {
                diff.push(format!("head: got {got:?}, the Kernel {want:?}"));
            }
        }
        "delta" => {
            let c = case.get("commit").and_then(s).ok_or("no commit")?;
            let a = want.as_array().ok_or("delta want unreadable")?;
            let want = Read::Answer((strs(a.first()), strs(a.get(1))));
            let got = m.delta(&c, &me);
            if got != want {
                diff.push(format!("delta({c}): got {got:?}, the Kernel {want:?}"));
            }
        }
        other => return Err(format!("list {other}")),
    }
    Ok(diff)
}

/// Would catch (R1): the model reading a Welcome whose cited Commit's tree is
/// unstated as one whose tree passes. The Kernel's M13.1 case counts as the
/// Kernel states it; with the cited Commit's `leaves` taken away it does not
/// (Kernel 0.6.22 `Stands::core`: no tree, "does not stand").
#[test]
fn model_reads_a_welcome_on_an_unstated_tree_as_not_counting() {
    let doc: Value = serde_json::from_str(FIXTURE).expect("the fixture parses");
    let mut case = doc["welcome"]
        .as_array()
        .expect("the welcome list")
        .iter()
        .find(|c| c["name"].as_str().is_some_and(|n| n.starts_with("M13.1 ")))
        .expect("M13.1")
        .clone();
    let w = case["welcome"].as_str().expect("its welcome").to_owned();
    assert_eq!(
        model(&case).unwrap().welcome_counts(&w),
        Read::Answer(true),
        "as the Kernel states it"
    );
    let rows = case["rows"].as_array_mut().expect("rows");
    let cited = rows
        .iter()
        .find(|r| r["id"].as_str() == Some(w.as_str()))
        .and_then(|r| r["cites"].as_str())
        .expect("the cited Commit")
        .to_owned();
    for r in rows.iter_mut() {
        if r["id"].as_str() == Some(cited.as_str()) {
            r.as_object_mut().expect("a row").remove("leaves");
        }
    }
    assert_eq!(
        model(&case).unwrap().welcome_counts(&w),
        Read::Answer(false)
    );
}

/// CC 5.1 "A reader's start" (ruled 2026-12-18): a deciding Commit's
/// `further_prev` outside the reader's starts' lines is read as held, not for
/// its tree. The Kernel changes M13.9a/b with its next release.
const RULED: &[(&str, &str)] = &[(
    "M13.9a the same with me = the first key alone: it does not stand",
    "stands(dec): got Answer(true), the Kernel Wait(\"gq\")",
)];

/// Would catch: the double's start reading (or its standing, head or delta
/// over starts) drifting from the Kernel's model before the pin. Every case
/// of every list runs; none is skipped.
#[test]
fn model_reads_every_kernel_start_case_as_the_kernel_does() {
    let doc: Value = serde_json::from_str(FIXTURE).expect("the fixture parses");
    let mut failures: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut ran = 0usize;
    for list in ["welcome", "standing", "heads", "delta"] {
        for case in doc.get(list).and_then(Value::as_array).expect("each list") {
            let name = case
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("(unnamed)")
                .to_owned();
            ran += 1;
            match run(list, case) {
                Ok(d) if d.is_empty() => {}
                Ok(d) => {
                    failures.insert(name, d);
                }
                Err(e) => {
                    failures.insert(name, vec![format!("NOT MAPPED: {e}")]);
                }
            }
        }
    }
    assert_eq!(ran, 60, "the fixture at kernel-v0.6.22 holds 60 cases");
    // Cases the Constitution has ruled on since this fixture: the double
    // follows the ruling, and each must differ from the fixture exactly so.
    // An entry goes when the Kernel's fixture carrying the ruling is vendored.
    for (case, want) in RULED {
        let got = failures.remove(*case);
        assert_eq!(
            got.as_deref(),
            Some(&[(*want).to_owned()][..]),
            "{case}: the ruled divergence, exactly"
        );
    }
    assert!(
        failures.is_empty(),
        "{} of {ran} cases differ from the Kernel:\n{}",
        failures.len(),
        failures
            .iter()
            .map(|(n, d)| format!("  {n}\n    {}", d.join("\n    ")))
            .collect::<Vec<_>>()
            .join("\n")
    );
}
