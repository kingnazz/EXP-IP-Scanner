# Brag plan — EXP IP Scanner

**What it is:** A free Windows network scanner from EXP Technical that detects the network you're on, sweeps it in seconds, and opens Remote Desktop, file shares, SSH or a web UI straight from the results.
**Who it's for:** IT consultants and techs walking onto a customer site who need to know "what's on this network" right now.
**What sets it apart:** Finds the quiet devices (ICMP + TCP + ARP, so the printer that ignores ping still shows up), services shown as words (`445 SMB`, `3389 RDP`, `9100 Print`), one right-click into RDP/SMB/SSH, portable, no admin rights, no telemetry, no database.
**Most impressive claim:** a full /24 swept with names, vendors and services in about three seconds (demo network), and the ARP-only Xerox that a ping sweep misses.
**Visual hook:** the real table filling row by row while the question "Who's on this network?" sits over it.
**Real UI shown:** the actual React app, built from this repo and driven in headless Chromium against its own built-in demo backend (`src/lib/demo.ts`), with a fake clock so every captured frame is deterministic. Dark theme, shipping window size 1180×780 at 2×.
**Tone:** `app-store` feature tour with `polished` restraint — the product is a serious tool, so confident and clean, no jokes. Brand: orange `#f58f31` on the app's dark canvas `#0e1218`, Inter (the app's fallback sans) at heavy weights with tight tracking like the site's headings, square corners and the site's orange-square accent.
**Share caption:** "Walk onto any network and know what's on it in seconds."

**Data:** everything on screen is the demo backend's fictional network (`*.exp.local`, `192.168.50.0/24`, public IP `203.0.113.42` from the documentation range). No real customer, host or person appears.

## Music

120 BPM (beat = 0.5 s, bar = 2 s), A minor (Am–F–C–G), synthesized in numpy: soft four-on-the-floor kick with sidechain duck, offbeat hats, sub-bass eighths, a plucked arpeggio whose pattern changes every 8 bars, a pad. Every cut lands on a beat. SFX are tuned to A and on the same grid: a soft tick for each click and keystroke, a filtered whoosh into every cut, a low hit on both logo moments, chord-tone bells as text lands. 1.6 s fade at the end.

## Storyboard (48.0 s, 96 beats)

Extended from the first 23 s cut at the user's request, to show more of what the app does.

| # | Time | Scene | On-screen text |
|---|---|---|---|
| 1 Hook | 0.0–4.0 | Cursor clicks **Scan**; real scan frames stream in at real speed. | "Who's on this network?" |
| 2 Result | 4.0–6.0 | Dive to the status bar: 26 devices found · 254 of 254 addresses · 3.2 sec. | "Swept in seconds." |
| 3 Reveal | 6.0–10.0 | Logo lands with a low hit; the site's tagline line by line. | "Scan the network. / Find the device. / Get to work." |
| 4 Adapter | 10.0–14.0 | Click the adapter picker: Ethernet (BEST), Wi-Fi, Cisco AnyConnect (VPN), vEthernet (VIRTUAL). | "Picks the right adapter." · "Your real network first. VPN and Hyper-V one click away." |
| 5 Summary | 14.0–17.5 | Spotlight on the network summary line; click its copy button. | "Knows where you're standing." · "Adapter, local IP, gateway and public IP. Copied in one click." |
| 6 Quiet devices | 17.5–20.5 | Orange outline around the ARP-only Xerox at .26. | "Finds the printer that ignores ping." · "ICMP · TCP · ARP, with no administrator rights" |
| 7 Vendors | 20.5–23.5 | Spotlight on the Manufacturer column. | "Names the hardware. / Offline." · "The IEEE OUI registry is built in." |
| 8 Services | 23.5–26.5 | Pan along dc01's service chips. | "Services, shown as words." |
| 9 Search | 26.5–30.0 | Click search, type R-D-P; the table filters to the 5 RDP hosts. | "Find it by name, MAC or service." |
| 10 Details | 30.0–33.5 | Double-click dc01; the details drawer opens. | "Every detail. / One double-click." |
| 11 Actions | 33.5–37.0 | Right-click fs01 → **Open Remote Desktop · 3389**. | "Right-click. Remote Desktop." |
| 12 Watch Mode | 37.0–40.5 | Click **Watch**; it rescans, "Watching every 10s". | "Watch Mode keeps scanning." · "Every 5, 10 or 30 seconds, flagging what changed." |
| 13 Export | 40.5–43.5 | Click **Export CSV**; toast "26 devices exported." | "CSV for Excel. / Rows for the ticket." |
| 14 Outro | 43.5–48.0 | Logo, facts on beats, URL. | "Free for Windows 10 & 11." · Portable · No admin rights · No telemetry · expipscanner.com |

Not shown: the PHP2Shell Security pass and Website check, because the browser demo backend returns no findings for them.
