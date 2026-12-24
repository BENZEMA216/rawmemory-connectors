# X timeline observer for Read for Agent

This optional profile describes the DOM of X and Twitter posts rendered in a Chromium tab. It is an experimental input for the extension build, separate from the connector daemons. It adds no runtime code, remote configuration, site API requests or manifest permissions. It is excluded from the daemon release set.

## What it observes

- On the HTTPS hosts and routes in `observer.json`, a top-level post needs a same-origin timestamp permalink. The observer reads the author, displayed post text and publication time where available. Multiple posts can be visible together. The timeline can include posts restricted to the signed-in reader. Visibility does not establish that the post was read or publicly accessible.
- The extension records a continuous interval after 750 ms of qualifying foreground visibility or direct engagement. A brief pass without interaction normally produces no post record. Native document visibility, the active tab, window focus and OS activity all participate.
- Like, unlike, bookmark, unbookmark, repost and undo are recorded when a trusted gesture is followed by the corresponding control change on the same post. A reverted transition or unconfirmed attempt retains the clicked card and its outcome without claiming success. A menu click alone is insufficient. A later server-side failure can still occur. Reposts that require a menu outside the post may remain unobserved.
- Direct messages, settings, compose and other excluded routes have no generic full-page fallback. Text from editors, nested posts and dialogs is excluded. Media, replies without a qualifying card and hidden content are not reconstructed. Full fidelity on a changing third-party site requires ongoing testing.
- Post views and observed actions are private local records. Separate browser bookmark history is collected by the desktop connector. An in-site bookmark and a browser bookmark are distinct.

## Build and test locally

Use the matching Raw Memory core checkout and this directory. Set `RAW_MEMORY_FEED_PROFILE` to the absolute path of `observer.json` before building. The default extension build has no community profiles.

```sh
export RAW_MEMORY_FEED_PROFILE="$PWD/browser-plugins/public-timeline/observer.json"
cd "$RAW_MEMORY_CORE"
npm --prefix extensions/browser test
npm --prefix extensions/browser run package
python3 scripts/bench_browser_attention.py --full
python3 scripts/bench_browser_attention.py --routes
python3 scripts/bench_browser_attention.py --offline
```

These commands require the core Python environment, extension dependencies and a Python with Playwright and Chromium. The browser test serves the adjacent synthetic `fixture.html` with DNS blocked. It creates its own browser profile and local Hub and makes no real posts, reactions, follows or saves. A fixture pass only verifies this markup contract.

To change a selector, update the fixture, the allowlisted JSON and the contract test together. Keep private routes denied and avoid selectors based on button labels or positional indexes.
