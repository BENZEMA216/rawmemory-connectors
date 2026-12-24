# Browser feed profiles

These are optional, inert data files for a matching Read for Agent build. Each profile provides a host and route allowlist, a card identity rule, a small set of field and interaction selectors, and an offline fixture. There are no daemon hooks, runtime downloads or additional browser permissions.

| Profile | Tested markup | Limits |
| --- | --- | --- |
| public-timeline | X cards with an owned timestamp link, a post body, an author, and replaceable like and bookmark buttons | A loading interstitial cannot supply posts. An action menu outside its original card cannot confirm a reaction. |
| note-stream | Xiaohongshu note cards with a cover link, note detail pages with one detail container, SVG heart and bookmark switches, including namespaced references | Only a unique card or an unambiguous open detail page can supply identity. Comments, dialog surfaces, and unavailable photo text are excluded. |
| forum-stream | Reddit post slots, canonical post links, accessible upvote and save buttons inside an open shadow root | Votes and likes are distinct. Controls within closed roots and detached menus may be missed. |

Only foreground observations on approved HTTPS paths qualify. Site bookmarks are distinct from native browser favorites. A direct interaction can establish which item was clicked even if its measured visibility is zero. Page transitions, rollbacks and unconfirmed outcomes remain distinct in the matching local Hub. Private routes, incognito windows and blocked domains stay excluded. Disabling feed capture pauses observation for these sites. The independent generic experiment stays off by default.

To build all three, start in the community repository with RAW_MEMORY_CORE set to the matching core checkout.

```sh
export RAW_MEMORY_FEED_PROFILE="$PWD/browser-plugins/public-timeline/observer.json"
export RAW_MEMORY_FEED_PROFILES="$PWD/browser-plugins/note-stream/observer.json:$PWD/browser-plugins/forum-stream/observer.json"
cd "$RAW_MEMORY_CORE"
npm --prefix extensions/browser run package
python3 scripts/smoke_browser_feed.py
python3 scripts/smoke_browser_feed_profiles.py
python3 scripts/bench_browser_attention.py --bench --feed-off --steps 60 --passes 2
```

The scripts use temporary browser profiles, a local test Hub and synthetic fixtures. A passing fixture establishes coverage for that layout only. No live account interaction is part of these tests.
