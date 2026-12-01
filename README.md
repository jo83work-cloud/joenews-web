# joenews-web

The browser version of **News Habit**, for reading on a laptop. A GitHub Actions job runs every 30 minutes (06:00–23:30 Brussels time). It fetches the news sources, drops promotions, groups the same story across outlets, ranks the stories by how many outlets cover them, and publishes a static page to GitHub Pages.

- **There's no server and no login.** The page is plain HTML. It is marked `noindex` and has a `robots.txt` that disallows crawlers.
- **Personal state stays in your browser.** 👍/👎 learning, read stories and your streak are stored in the browser's `localStorage`, never in this repository.
- **To change interests or sources,** edit `config.json`. Sections appear in the order they're listed. A feed is either a direct `url` or a Google News query (`gnews`: `search` / `site` / `topic` / `top`, with `region` and `lang`).

## Files

| File | Purpose |
|---|---|
| `build.py` | Fetches, filters, groups and ranks the stories, then renders `_site/index.html` and `data.json`. Uses only the Python standard library. |
| `template.html` | The page. It has its own 👍/👎 learning (same rules as the phone app), read state and streak. |
| `config.json` | Your sections and sources. |
| `.github/workflows/pages.yml` | The schedule and the Pages deploy. |

## Run locally

```bash
python3 build.py --out _site && xdg-open _site/index.html
```

Feeds that couldn't be reached are listed at the bottom of the page. One broken feed never breaks the build.
