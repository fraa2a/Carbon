# Design

The Carbon window, a React page in `crates/ui-tauri/web`. Read with PRODUCT.md.

## Direction

Calm, rounded and neutral. One glance says whether the PC is protected; every other
page does one job with controls that look the same everywhere. Nothing decorates: colour
means state, and only the logo on the overview glows.

## Colour

Tokens live in `web/style.css`. True neutral greys, no blue or warm tint.

- Window `#151515`; page `#1E1E1E`; cards `#252525`; inputs and hover `#2C2C2C`; selected
  `#333333`; borders `#3C3C3C`.
- Text: `#FAFAFA` titles, `#E5E5E5` body, `#A3A3A3` secondary.
- The primary button is `#FAFAFA` on dark. There is no accent colour.
- State: good `#75D79A`, warn `#F0BB62`, bad `#FF8989`. Never the only cue: pair each with a
  word or an icon. A switch that is on is green, a bin is red.

## Shape

- Radii: page 16px, cards 16px, dialogs 18px, buttons and inputs 10px, switches and pills full.
- The page is a rounded panel inside the darker window. The sidebar has no border and no
  stripe: a filled pill slides to the current page.
- Window buttons are 32px rounded squares.

## Type

Segoe UI Variable. Verdict 32px, page title 24px, card title 14px, body 13px, meta 12px.
Cascadia Mono only for paths, command lines and hashes.

## Pages

- **Overview**: verdict with one action, three layers (baits, site blocker, antivirus), then
  problems and stopped programs. A program the user let run is never listed as a threat. A
  program waiting for a decision takes the whole page.
- **Baits**: cards with the real logo of the app each one imitates, always an on/off switch.
- **Site blocker**: the master switch, the user's own sites, filter lists, DNS provider.
- **Apps**: online now, recent or blocked; seven rows a page, in alphabetical order.
- **History**: events by day, quarantine, trusted programs.

## Rules

- **The verdict is honest.** "Protected" needs watched baits and the site blocker. One of the
  two is "Partly protected", neither is "Not protected". The wording lives in `view.rs`.
- **Nothing pushes the page.** Details open in a sheet, questions in a dialog, answers in a
  toast at the bottom right.
- **Lists are bounded**: pages or a scroll area of their own, never an endless feed.
- **States:** every list says why it is empty and when it is still loading.

## Icons

Solar (CC BY 4.0), linear, bold when selected. Their shapes are copied into
`src/icons.tsx`. App logos are in `src/logos` and belong to their owners.

## Small windows

Minimum 720x540. Below 860px the sidebar becomes a rail of icons with tooltips; below
1000px side by side cards stack.

## Keyboard

Every control has a 2px ring at keyboard focus. Dialogs keep Tab inside, close on Escape and
give focus back.
