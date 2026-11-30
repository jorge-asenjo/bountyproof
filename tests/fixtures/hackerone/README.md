# HackerOne fixtures

Recorded API responses for `tests/test_hackerone_mcp.py`, so the tests run without network.

- `public-*.json`: real responses from HackerOne's public GraphQL and a disclosed report page,
  recorded on 30-nov-2026 through the server's own queries, then anonymised (program `acme`, hosts
  under `target.example`, generic titles and text). Field names and shapes are untouched.
- `hacker-*.json`: the logged-in Hacker API (`/v1/hackers`). Not recorded (it needs a personal
  token): written to the shape of HackerOne's API documentation. Replace them with recordings when a
  token is at hand.
