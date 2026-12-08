# Discovery dossiers

One file per discovery shard, written by the orchestrator the moment that shard's discoverer
answers, before anything else. A hunt cut by a usage limit or a network error keeps every shard
that already finished, and a fresh run only re-spawns the shards that have no file here.

- `_shards.md`: the shard plan, written before the discoverers are spawned. One line per shard:
  `- <slug>: <artifact / trust boundary>`.
- `<slug>.md`: that shard's discoverer output, saved as it came back. The orchestrator then merges
  its hypotheses into `notes/case-file.md`; this file stays as the raw record.
