# Design

The Carbon window, drawn in Slint (`crates/ui-slint/ui/app.slint`). Read with PRODUCT.md.

## Direction

A night watchman's round: every bait is a station, checked every ten minutes.
Calm by default, unmistakable when something is caught. A dense, quiet desktop
security tool, not a dashboard of score rings and floating cards.

## Colour

Tokens live in `Theme`.

- Canvas `#0A0A0A`; layers `#111111`, `#161616`, `#1C1C1C`; borders `#222222`, `#2A2A2A`, 1px.
- Text: `#FAFAFA` headings, `#EDEDED` body, `#A3A3A3` secondary, `#8A8A8A` the faintest
  text allowed. `#525252` and darker are never used for words.
- Accent ice blue `#8EB6FF`: the primary action and selection only.
- State: good `#5BD38A`, warn `#E8B04B`, bad `#F2685F`. Never the only cue: pair each with a
  word, a `StationMark` shape or an icon.

## Type

Segoe UI Variable. Verdict 34px bold (24px for a catch title), page title 26px, detail title
20px, panel title 15px, body 13 to 14px, meta 12px, paths 11px. Cascadia Mono only for
command lines, hashes and file locations.

## Layout

- 224px side rail; content at most 880px, gutters 44px (24px below 640px of content width).
- Window 780x520 to any size. Nothing may overflow or lose meaning at the minimum.
- `Panel` groups rows split by hairlines. No panels inside panels as decoration.
- Radii: panels 10px, controls 8px, badges 6px.

## Rules

- **Nothing pushes the page.** Home has one verdict slot that a catch or a changed bait takes
  over. Answers to actions use the floating `Notice`. Questions use a dialog (`ConfirmBait`).
- **Pillars** (Baits, Thief Catcher, NetShield, Coding Agents) are one board in the verdict
  panel: name, mark and state word, one short number. Each opens its page.
- **Catches** show the same `Forensics` and `CatchActions` on Home and History. One primary
  action (Quarantine, or Close it for a shared runtime); Trust is outlined in red.
- **Lists with detail** (Baits): list left, detail right, each scrolling on its own.
- **States:** every list says why it is empty, and says when the service has not answered.

## Icons

Solar Linear (`ui/icons`, CC BY 4.0), 14 to 30px, tinted from the tokens.

## Keyboard

Every control is a `Pressable` with a 2px ring at keyboard focus, and pages scroll to it.
Dialogs keep Tab inside and close on Escape. Lists are updated in place (`sync` in `main.rs`)
so a refresh does not drop focus.
