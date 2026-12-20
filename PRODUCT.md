# Product

<!-- impeccable:product-schema 1 -->

## Platform

desktop

Windows desktop app: a Tauri 2 window (WebView2) with its own frame and top
bar, not a website. The UI stays swappable (see ARCHITECTURE.md).

## Users

The general public on Windows, mostly non-technical. They want their PC safe
from info-stealers and token grabbers without learning how those work. They
open Carbon to check they are protected, to react when something is caught,
and occasionally to adjust baits or network blocking.

## Product Purpose

A free protection app combining two things: bait files (fake wallets,
sessions, password lists) that flag unexpected access for review; and a
per-app network filter with blocklists in the spirit of Portmaster. Success:
the user feels protected at a glance and understands any catch in plain words.

## Positioning

Catches stealers by behaviour, not signatures: baits are chosen per PC from
the apps the user does not have, so any program touching them is suspect.
Free, open source (GPL-3.0-or-later). Resource usage must be measured on each release candidate.

## Operating Context

Runs as a Windows service with a tray icon; the window is opened now and then.
Moments that matter: a glance at status; a catch (alarm, then calm decision:
trust it or remove it); managing baits; managing network blocks.

## Capabilities and Constraints

- Implemented: bait monitoring, Guard decisions, quarantine, DNS filtering,
  app network rules, service health, history and desktop settings.
- The installed app shows everything without administrator rights. Weakening
  protection asks Windows for permission, one action at a time. Other programs
  get redacted health. The service runs independently.
- Windows x64, Tauri 2 and WebView2. React 19, shadcn/ui (Radix), Vite,
  local assets and bottom-right react-hot-toast feedback. See ARCHITECTURE.md.
- Test builds only; no claim of detection efficacy or stable release readiness.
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
