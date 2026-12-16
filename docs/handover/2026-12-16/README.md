# Working notes, 2026-12-16

The machine the 47 line was built on is being put away. This folder holds what was only on it.
None of it is a specification: the code, the issues and the Constitution come first.

| Start with | What it is |
|---|---|
| `notes/base63_drafts/README.txt` | The file-download fixes (#1153 and followers): drafts, order, and the test results without them. None has been compiled or run. |
| `notes/mls_status.md`, `notes/mls_completion_plan.md` | The MLS work on `mls/47.5`, and what Persist and Kernel must bring first |
| `notes/kernel_device_cases.md` | 40 cases of a person with two devices on a real store: 11 as expected, 29 not |
| `notes/room_rows/` | What a key that isn't on a room's founding record can do, with the log (`rr3.log`) |
| `notes/withhold_second_bundle.md` | A node that holds two founding bundles doesn't start its mesh |
| `notes/cleanup_status.md`, `notes/cleanup_census.md` | The code cleanup: what's done and what's open |
| `draft_patches.tar.gz` | The `.patch` files that belong to the notes |
| `uncommitted_changes.tar.gz` | Uncommitted changes of 22 worktrees (first line of each `.txt`: the commit it goes on) and three old stashes |

Branches: `build/persist-63.1` (the next release's base), `fix/1148-held-link`, `fix/1148-on-47.4.4` (the same fix on the
released version), `mls/47.5`, `test/two-devices-local`, `test/room-rows-local`, `cleanup/47.5`. Older work is under
`archive/2026-12-16/`; nothing there is needed for the next release.

Not here: 18 stores written by the released version for upgrade tests (111 MB), and test databases of the stuck file runs.
Paths such as `<scratch>` were on the old machine and are gone.

Order of releases: Kernel, Persist 63.1.0, Edge on it, then Server 0.7.2.
