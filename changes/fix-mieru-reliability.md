Fixed

- Keep partial Mieru TCP frames across session cleanup and release private connections when a chain dial is cancelled.
- Report partial 0-RTT writes accurately and distinguish requests sent through a proxy chain from successful target connections.
- Reject malformed Mieru ranges and conflicting port aliases. Honor the selected profile even when an inactive profile uses unsupported options.
- Include Mieru in release binaries built with explicit feature lists.
