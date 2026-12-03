# Brag plan — EXP IP Scanner

**What it is:** A free Windows network scanner from EXP Technical that detects the network you're on, sweeps it in seconds, and opens Remote Desktop, file shares, SSH or a web UI straight from the results.
**Who it's for:** IT consultants and techs walking onto a customer site who need to know "what's on this network" right now.
**What sets it apart:** Finds the quiet devices (ICMP + TCP + ARP, so the printer that ignores ping still shows up), services shown as words (`445 SMB`, `3389 RDP`, `9100 Print`), one right-click into RDP/SMB/SSH, portable, no admin rights, no telemetry, no database.
**Most impressive claim:** a full /24 swept with names, vendors and services in about three seconds (demo network), and the ARP-only Xerox that a ping sweep misses.
**Visual hook:** the real table filling row by row while the question "Who's on this network?" sits over it.
**Real UI shown:** the actual React app, built from this repo and driven in headless Chromium against its own built-in demo backend (`src/lib/demo.ts`), with a fake clock so every captured frame is deterministic. Dark theme, shipping window size 1180×780 at 2×.
**Tone:** `polished` leaning `app-store` — the product is a serious tool, so confident and clean, no jokes. Brand: orange `#f58f31` on the app's dark canvas `#0e1218`, Inter (the app's fallback sans) at heavy weights with tight tracking like the site's headings, square corners and the site's orange-square accent.
**Share caption:** "Walk onto any network and know what's on it in seconds."

**Data:** everything on screen is the demo backend's fictional network (`*.exp.local`, `192.168.50.0/24`, public IP `203.0.113.42` from the documentation range). No real customer, host or person appears.

## Music

120 BPM (beat = 0.5 s, bar = 2 s), A minor, synthesized in numpy: soft four-on-the-floor kick, offbeat closed hats, sub-bass on root notes, a plucked arpeggio, a pad. Every cut lands on a beat; SFX (soft tick for clicks, filtered whoosh into cuts, a low hit on the logo) are tuned to A and quantized to the same grid. Fade-out over the last bar.

## Storyboard (23.0 s, 46 beats)

| # | Time | Beats | Scene | On-screen text |
|---|---|---|---|---|
| 1 Hook | 0.0–4.0 | 8 | App window, subnet pre-filled. Cursor glides to **Scan**, clicks at 0.5 s. Real scan frames play at real speed: rows stream in, names resolve, vendors fill. Gentle push-in. | "Who's on this network?" (in by 0.2 s, holds to 4.0) |
| 2 Result | 4.0–6.0 | 4 | Camera dives to the real status bar: "26 devices found · 254 of 254 addresses scanned · 3.2 sec". | "Swept in seconds." |
| 3 Reveal | 6.0–10.0 | 8 | Dip to dark. Orange square accent slides in, white logo lands on the beat with a low hit, then the site's real tagline line by line. | "Scan the network. / Find the device. / Get to work." (all on by 6.9, holds 3.1 s) |
| 4 Highlight: quiet devices | 10.0–13.0 | 6 | Back in the finished table, zoomed on rows .25–.27. Orange outline sweeps around the Xerox at .26 that answers nothing but ARP. | "Finds the printer that ignores ping." + small "ICMP · TCP · ARP — no admin rights" |
| 5 Highlight: services | 13.0–16.0 | 6 | Slow pan along dc01's Services chips: `53 DNS 135 MS RPC 139 NetBIOS 389 LDAP 445 SMB 3389 RDP`. | "Services, shown as words." |
| 6 Highlight: actions | 16.0–19.0 | 6 | Cursor right-clicks fs01 at 16.5 → the real context menu; glides to **Open Remote Desktop · 3389**, click pulse at 18.0. | "Right-click. Remote Desktop." |
| 7 Outro | 19.0–23.0 | 8 | Logo, three facts pop in on beats, URL. | "Free for Windows 10 & 11" · "Portable" "No admin rights" "No telemetry" · expipscanner.com |

Total = 4 + 2 + 4 + 3 + 3 + 3 + 4 = 23 s.
