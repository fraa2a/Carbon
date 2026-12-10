# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

Windows desktop app: a Tauri 2 window (WebView2) with its own frame and top
bar, not a website. The UI stays swappable (see ARCHITECTURE.md).

## Users

The general public on Windows, mostly non-technical. They want their PC safe
from info-stealers and token grabbers without learning how those work. They
open Carbon to check they are protected, to react when something is caught,
and occasionally to adjust baits or network blocking.

## Product Purpose

A free protection app combining two things: bait files (fake wallets,
sessions, password lists) planted where nothing legitimate ever reads them, so
whatever opens them is caught, frozen and cut off from the internet; and a
per-app network filter with blocklists in the spirit of Portmaster. Success:
the user feels protected at a glance and understands any catch in plain words.

## Positioning

Catches stealers by behaviour, not signatures: baits are chosen per PC from
the apps the user does not have, so any program touching them is suspect.
Free, open source (GPL-3.0). The window uses about 180 MB of private memory
with WebView2 included; a 10 MB executable.

## Operating Context

Runs as a Windows service with a tray icon; the window is opened now and then.
Moments that matter: a glance at status; a catch (alarm, then calm decision:
trust it or remove it); managing baits; managing network blocks.

## Capabilities and Constraints

- Built: service, baits (23 kinds, planted per PC), live status over a pipe.
- Planned: detection and response (freeze, cut internet, quarantine), history,
  trusted programs, NetShield (DNS blocklists, per-app rules), settings.
- Tauri 2.13 with WebView2 (GPU accelerated); Preact and htm, no build step.
- UI language: English.

## Brand Commitments

- Name: Carbon.
- Reference given by the user: screenshots of "ABA", an app with the same
  idea. Inspiration only, to be done better; never copied.

## Evidence on Hand

No users, testimonials, benchmarks or press yet. Do not invent any.

## Product Principles

- Plain words over jargon: say what happened and what to do.
- Calm by default, unmistakable when something is caught.
- Never claim protection that is not running; show what is off.
- Every destructive action is reversible or clearly confirmed.

## Accessibility & Inclusion

Keyboard use and readable contrast on every screen; no meaning carried by
colour alone.
