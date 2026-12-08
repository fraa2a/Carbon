---
version: 1
slug: "crates-ui-slint-ui-app-slint"
primary_target: "crates/ui-slint/ui/app.slint"
related_targets: []
---

Scope: the Carbon desktop window (Slint), Operate mode. Screens now: Home, Baits. Later: History, Network, Settings join the same rail.
Audience: the general public on Windows, non-technical. Job: see at a glance that the PC is guarded, understand any trouble in plain words, add or remove baits.

## Direction contract

THESIS: Carbon is a night watchman's round. Every bait is a station on the round, checked every ten minutes. Refuses the category default of a giant shield, a score ring and a grid of feature cards.

OWN-WORLD: jet black neutrals (#0A0A0A page, #000 rail, #161616 raised rows, #2A2A2A hairlines), text #EDEDED / #A3A3A3. Colour only means state: green armed, amber partial, red changed. Primary action is light ink on black. Stations are marks that read without colour: filled square armed, hollow square not planted, struck square changed. Segoe UI Variable, one body size, weight carries rank. 1px hairlines, no cards, no glow.

STORY: the user sees the verdict, sees the round (how many stations, when it last passed, the time to the next pass drawn to scale), and acts only when a station is struck.

FIRST VIEWPORT: left rail (wordmark, Home, Baits with count, service line at bottom). Home: verdict headline top left with one plain sentence; below it the round, a full-width line of stations grouped by kind with counts, and the ten-minute interval as a bar to scale with elapsed time; a struck station raises a held alert band above everything with Replant.

FORM: grounded candidate 4 of 7 (night watchman's guard tour). seed:b58da39315f5fedb. Raises: gate board (an alert holds until the user acts), labanotation (interval length equals duration), exposure record (state shape, not colour alone), Japanese density (strict hairline system), Saville sleeve (vast unprinted black, one element owns the field), acetate manual (one type size does the work).

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
