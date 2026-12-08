//! The Carbon desktop app.
//!
//! This crate only draws. All state comes from `carbon-client`; `view.rs`
//! turns it into texts and tones, and this file hands them to Slint and sends
//! button presses back as requests. A different front end would replace this
//! crate and keep everything else.

#![windows_subsystem = "windows"]

mod view;

use std::rc::Rc;

use carbon_client::{ClientHandle, Request};
use slint::{ComponentHandle, ModelRc, VecModel};

slint::include_modules!();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let window = AppWindow::new()?;
    let weak = window.as_weak();

    // Kept alive for the whole run: dropping the last handle stops the client.
    let client = carbon_client::start("carbon-ui-slint", move |state| {
        let screen = view::Screen::from_state(state);
        let baits = view::baits(state);
        let _ = weak.upgrade_in_event_loop(move |window| show(&window, screen, baits));
    })?;

    let actions = client.clone();
    window.on_set_bait_enabled(move |id, enabled| {
        send(&actions, Request::SetBaitEnabled { id: id.into(), enabled });
    });
    let actions = client.clone();
    window.on_replant_bait(move |id| send(&actions, Request::ReplantBait { id: id.into() }));

    window.run()?;
    Ok(())
}

/// Fire and forget: the new state arrives as an event, so only failures
/// matter here.
fn send(client: &ClientHandle, request: Request) {
    client.request_with(request, |result| {
        if let Err(e) = result {
            eprintln!("request failed: {e}");
        }
    });
}

fn show(window: &AppWindow, screen: view::Screen, (baits_title, baits): (String, Vec<view::BaitLine>)) {
    window.set_headline(screen.headline.into());
    window.set_detail(screen.detail.into());
    window.set_tone(screen.tone as i32);
    let rows: Vec<ModuleRow> = screen
        .modules
        .into_iter()
        .map(|m| ModuleRow { name: m.name.into(), state: m.state.into(), tone: m.tone as i32 })
        .collect();
    window.set_modules(ModelRc::from(Rc::new(VecModel::from(rows))));

    window.set_baits_title(baits_title.into());
    let rows: Vec<BaitRow> = baits
        .into_iter()
        .map(|b| BaitRow {
            id: b.id.into(),
            title: b.title.into(),
            state: b.state.into(),
            location: b.location.into(),
            tone: b.tone as i32,
            enabled: b.enabled,
            changed: b.changed,
        })
        .collect();
    window.set_baits(ModelRc::from(Rc::new(VecModel::from(rows))));
}
