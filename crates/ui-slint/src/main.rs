//! The Carbon desktop app.
//!
//! This crate only draws. All state comes from `carbon-client`; `view.rs`
//! turns it into texts and tones, and this file hands them to Slint. A
//! different front end would replace this crate and keep everything else.

#![windows_subsystem = "windows"]

mod view;

use std::rc::Rc;

use slint::{ComponentHandle, ModelRc, VecModel};

slint::include_modules!();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let window = AppWindow::new()?;
    let weak = window.as_weak();

    // Kept alive for the whole run: dropping the last handle stops the client.
    let _client = carbon_client::start("carbon-ui-slint", move |state| {
        let screen = view::Screen::from_state(state);
        let _ = weak.upgrade_in_event_loop(move |window| show(&window, screen));
    })?;

    window.run()?;
    Ok(())
}

fn show(window: &AppWindow, screen: view::Screen) {
    window.set_headline(screen.headline.into());
    window.set_detail(screen.detail.into());
    window.set_tone(screen.tone as i32);
    let rows: Vec<ModuleRow> = screen
        .modules
        .into_iter()
        .map(|m| ModuleRow { name: m.name.into(), state: m.state.into(), tone: m.tone as i32 })
        .collect();
    window.set_modules(ModelRc::from(Rc::new(VecModel::from(rows))));
}
