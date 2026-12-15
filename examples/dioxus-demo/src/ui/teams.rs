//! The team notes panel (R77 slice 8): the team the account's roster names,
//! a field that writes a note into it, the team's notes with every peer-applied
//! row marked provisional by its author's account, one line per applied,
//! confirmed, rolled back or refused peer write, and the tidy control that
//! runs the eviction pass.
//!
//! The panel is native only, since the provenance reads and the peer events
//! sit behind the client's `peer` feature, and stands beside the peer panel
//! like it, in the panes' look with its own colour. Its notes and events stay
//! plain lines, which the star walk reads off the page dumps the way it reads
//! the `linked:` ones.

use dioxus::prelude::*;
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::fa_solid_icons::{FaBroom, FaClockRotateLeft, FaPlus, FaUsers};

use crate::platform::native::SessionParts;
use connetto_client::KeyValue;
use connetto_demo_support as support;
use connetto_dioxus::use_live;

/// The event lines the panel keeps, newest last.
const MAX_EVENT_LINES: usize = 40;

/// Appends the lines to the panel's standing, keeping the newest
/// [`MAX_EVENT_LINES`].
#[cfg(feature = "peer")]
fn append_lines(
    lines: &mut Signal<Vec<support::view::TeamEvent>>,
    added: Vec<support::view::TeamEvent>,
) {
    let mut held = lines.write();
    held.extend(added);
    if held.len() > MAX_EVENT_LINES {
        let excess = held.len() - MAX_EVENT_LINES;
        held.drain(..excess);
    }
}

/// The team the picker names, filled with the first team `roster` names
/// while the picker stands empty. The effect reads the roster, so a roster
/// landing after the panel mounts fills the picker too.
#[cfg(feature = "peer")]
fn use_first_team(roster: ReadSignal<Vec<support::Team>>) -> Signal<Option<support::TeamIdentity>> {
    let mut team = use_signal(|| None);
    use_effect(move || {
        let first = roster.read().first().map(|team| team.identity);
        if let Some(first) = first
            && team.peek().is_none()
        {
            team.set(Some(first));
        }
    });
    team
}

/// The team notes panel (R77 slice 8): the team picker, the note's field and
/// write, the team's notes with the peer rows marked provisional, and one
/// line per R77 event.
#[cfg(feature = "peer")]
#[component]
pub(crate) fn TeamNotesPanel(parts: SessionParts) -> Element {
    let client = parts.0.client.clone();

    // The teams the account's roster names, the picker's source.
    let teams_live = use_live(
        &client,
        support::TeamsOfAccount,
        connetto_client::Lifetime::Element,
    );
    let teams: Vec<support::Team> = teams_live.value().read().iter().cloned().collect();
    let mut team = use_first_team(teams_live.value());

    // One line per R77 event, the panel's standing the run reads off the page.
    let events: Signal<Vec<support::view::TeamEvent>> = use_signal(Vec::new);
    let event_rx = client.events();
    {
        let mut lines = events;
        use_hook(move || {
            spawn(async move {
                let mut rx = event_rx;
                while let Ok(event) = rx.recv().await {
                    let added = support::provisional_events(&event);
                    if !added.is_empty() {
                        append_lines(&mut lines, added);
                    }
                }
            })
        });
    }

    // The tidy control's client, the pass this replica runs.
    let tidy_client = client.clone();
    let tidy_events = events;

    let picked = *team.read();
    let picked_line = support::view::team_line(
        teams
            .iter()
            .find(|team| Some(team.identity) == picked)
            .map_or("", |team| team.name.as_str()),
    );
    let names = teams
        .iter()
        .map(|team| team.name.clone())
        .collect::<Vec<_>>();
    let event_lines = events.read().clone();
    rsx! {
        div { class: "panel toned tone-team",
            h2 {
                Icon { icon: FaUsers, width: 14, height: 14 }
                "team notes "
                span { class: "badge synced", "synced + peer" }
            }
            p { "{picked_line}" }
            p { {support::view::teams_line(&names)} }
            select {
                name: "team",
                value: picked.map(|team| format!("{}/{}", team.namespace_id, team.id)).unwrap_or_default(),
                onchange: move |event| {
                    let value = event.value();
                    team.set(teams_live.value().read().iter()
                        .find(|team| format!("{}/{}", team.identity.namespace_id, team.identity.id) == value)
                        .map(|team| team.identity));
                },
                for entry in teams {
                    option {
                        value: format!("{}/{}", entry.identity.namespace_id, entry.identity.id),
                        "{entry.name}"
                    }
                }
            }
            if let Some(picked) = picked {
                TeamNotes {
                    key: "{picked.namespace_id}/{picked.id}",
                    parts: parts.clone(),
                    team: picked,
                }
            }
            if !event_lines.is_empty() {
                h3 {
                    Icon { icon: FaClockRotateLeft, width: 12, height: 12 }
                    "peer activity"
                }
                div { class: "lines",
                    for event in event_lines {
                        p {
                            "{event.line}"
                            if let Some(account) = event.by {
                                " by "
                                super::Badge { account }
                            }
                        }
                    }
                }
            }
            div { class: "row",
                button {
                    onclick: move |_| {
                        let client = tidy_client.clone();
                        let mut lines = tidy_events;
                        spawn(async move {
                            match client.tidy().await {
                                Ok(()) => {
                                    let remaining = client
                                        .provisional_rows()
                                        .await
                                        .map(|rows| {
                                            rows.iter()
                                                .filter(|row| {
                                                    row.state
                                                        == connetto_client::provisional::ProvisionalState::Provisional
                                                })
                                                .count()
                                        })
                                        .unwrap_or_default();
                                    append_lines(
                                        &mut lines,
                                        vec![support::view::TeamEvent::plain(
                                            support::tidy_line(remaining),
                                        )],
                                    );
                                }
                                Err(err) => {
                                    tracing::error!(error = %err, "the tidy pass failed");
                                    append_lines(
                                        &mut lines,
                                        vec![support::view::TeamEvent::plain(format!(
                                            "tidy: the pass failed: {err}"
                                        ))],
                                    );
                                }
                            }
                        });
                    },
                    Icon { icon: FaBroom, width: 14, height: 14 }
                    "Tidy"
                }
            }
            if let Some(err) = teams_live.error().read().clone() {
                p { class: "error", "teams error: {err}" }
            }
            super::PaneInfo { text: support::TEAM_INFO }
        }
    }
}

/// One team's half of the panel: its notes with the peer rows marked
/// provisional, and the note's field and write.
#[cfg(feature = "peer")]
#[component]
fn TeamNotes(parts: SessionParts, team: support::TeamIdentity) -> Element {
    let client = parts.0.client.clone();
    let author = parts.0.native.session().map(|session| *session.user_id());
    let notes_live = use_live(
        &client,
        support::TeamNotesFor { team },
        connetto_client::Lifetime::Element,
    );
    // The team's roster rows, which the replica settles a peer's note against.
    let members_live = use_live(
        &client,
        support::TeamMembersOf { team },
        connetto_client::Lifetime::Element,
    );
    // The notes' lines, the peer rows marked provisional off the provenance.
    let note_lines: Signal<Vec<(support::TeamNote, Option<String>)>> = use_signal(Vec::new);
    {
        let marks_client = client.clone();
        let mut lines = note_lines;
        use_hook(move || {
            spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    let rows: Vec<support::TeamNote> =
                        notes_live.value().peek().iter().cloned().collect();
                    let mut held = Vec::with_capacity(rows.len());
                    for row in rows {
                        let key = vec![KeyValue::Blob(row.id.as_bytes().to_vec())];
                        let account = marks_client
                            .provenance("team_notes", &key)
                            .await
                            .ok()
                            .flatten()
                            .filter(|record| {
                                record.state
                                    == connetto_client::provisional::ProvisionalState::Provisional
                            })
                            .map(|record| record.account);
                        held.push((row, account));
                    }
                    if *lines.peek() != held {
                        lines.set(held);
                    }
                }
            })
        });
    }
    // The note's field and its last write's outcome.
    let mut note: Signal<String> = use_signal(String::new);
    let outcome: Signal<String> = use_signal(|| "idle".to_owned());
    let write_client = client.clone();
    let write_team = team;
    let write_author = author;
    let write_outcome = outcome;

    let notes_error = notes_live.error().read().clone();
    let members: Vec<rosetta_uuid::Uuid> = members_live.value().read().iter().copied().collect();
    let lines = note_lines.read().clone();
    let outcome = outcome.read().clone();
    rsx! {
        p { {support::view::members_line(&members)} }
        div { class: "members",
            for member in members {
                super::Badge { account: member.to_string() }
            }
        }
        div { class: "lines",
            if lines.is_empty() {
                p { class: "status", "no notes in this team yet" }
            }
            for (note, provisional) in lines {
                p {
                    "note: {note.body} by "
                    super::Badge { account: note.author_id.to_string() }
                    if let Some(account) = provisional {
                        " (provisional from {account})"
                    }
                }
            }
        }
        if let Some(err) = notes_error {
            p { class: "error", "notes error: {err}" }
        }
        div { class: "row",
            input {
                r#type: "text",
                name: "note-body",
                placeholder: "a note for the team",
                value: "{note}",
                oninput: move |event| note.set(event.value()),
            }
            button {
                class: "primary",
                onclick: move |_| {
                    let client = write_client.clone();
                    let team = write_team;
                    let author = write_author;
                    let mut note = note;
                    let mut outcome = write_outcome;
                    spawn(async move {
                        let Some(author) = author else {
                            return;
                        };
                        let body = note.peek().trim().to_owned();
                        if body.is_empty() {
                            outcome.set("the note needs some text".to_owned());
                            return;
                        }
                        match support::add_team_note(
                            &client,
                            &team,
                            &author,
                            &body,
                        )
                        .await
                        {
                            Ok(_) => {
                                note.set(String::new());
                                outcome.set("note added".to_owned());
                            }
                            Err(err) => outcome.set(format!("note add failed: {err}")),
                        }
                    });
                },
                Icon { icon: FaPlus, width: 14, height: 14 }
                "Add note"
            }
        }
        p { class: "status", {outcome} }
    }
}

#[cfg(all(test, feature = "peer"))]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use dioxus::dioxus_core::NoOpMutations;
    use dioxus::prelude::*;

    use super::use_first_team;

    thread_local! {
        static ROSTER: RefCell<Option<Signal<Vec<super::support::Team>>>> = const { RefCell::new(None) };
        static PICKED: RefCell<Option<super::support::TeamIdentity>> = const { RefCell::new(None) };
    }

    fn team(number: u8) -> super::support::Team {
        super::support::Team {
            identity: super::support::TeamIdentity {
                namespace_id: [1; 16].into(),
                id: [number; 16].into(),
            },
            name: format!("T{number}"),
        }
    }

    fn picker() -> Element {
        let roster = use_signal(Vec::<super::support::Team>::new);
        let team = use_first_team(roster.into());
        ROSTER.with(|slot| *slot.borrow_mut() = Some(roster));
        PICKED.with(|picked| *picked.borrow_mut() = *team.read());
        rsx! {}
    }

    /// Lets the dom run its effects and renders until it has no work left.
    async fn settle(dom: &mut VirtualDom) {
        for _ in 0..5 {
            if tokio::time::timeout(Duration::from_millis(50), dom.wait_for_work())
                .await
                .is_err()
            {
                break;
            }
            dom.render_immediate(&mut NoOpMutations);
        }
    }

    /// The roster lands after the panel mounts, as it does when the live
    /// query's first refresh comes back, and the picker still names its
    /// first team, which is what shows the note form.
    #[tokio::test]
    async fn a_roster_landing_after_mount_picks_its_first_team() {
        let mut dom = VirtualDom::new(picker);
        dom.rebuild_in_place();
        settle(&mut dom).await;
        assert_eq!(PICKED.with(|picked| *picked.borrow()), None);

        let mut roster = ROSTER.with(|slot| slot.borrow().expect("the picker rendered"));
        dom.in_runtime(|| roster.set(vec![team(1), team(2)]));
        settle(&mut dom).await;
        assert_eq!(
            PICKED.with(|picked| *picked.borrow()),
            Some(team(1).identity)
        );
    }

    /// A picked team stands when the roster changes afterwards, so a team
    /// the user typed is not overwritten either.
    #[tokio::test]
    async fn a_picked_team_stands_when_the_roster_changes() {
        let mut dom = VirtualDom::new(picker);
        dom.rebuild_in_place();
        let mut roster = ROSTER.with(|slot| slot.borrow().expect("the picker rendered"));
        dom.in_runtime(|| roster.set(vec![team(1)]));
        settle(&mut dom).await;
        assert_eq!(
            PICKED.with(|picked| *picked.borrow()),
            Some(team(1).identity)
        );

        dom.in_runtime(|| roster.set(vec![team(0), team(1)]));
        settle(&mut dom).await;
        assert_eq!(
            PICKED.with(|picked| *picked.borrow()),
            Some(team(1).identity)
        );
    }
}
