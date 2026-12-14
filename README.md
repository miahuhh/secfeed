# secfeed

Security news aggregator: RSS feeds plus CISA KEV count, rebuilt hourly.

Local:  python3 fetch.py && python3 -m http.server -d site 8000
Deploy: push to a new GitHub repo, then Settings > Pages > Source: GitHub Actions.
Feeds:  edit FEEDS in fetch.py. Tag keywords: TAGS.
