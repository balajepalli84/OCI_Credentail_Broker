# Storage and search at higher volumes

Audit search pages by descending sequence number. Each page contains up to 50 matches. The cursor excludes records already returned, even when new events arrive. A selective substring or date filter can still read the full audit index. Personal approval history currently examines the approvals embedded in each request.

1. Measure rows read, OCI read units, response size and p95 latency with 10,000 and 100,000 events. Include older time windows, sparse matches, empty results, concurrent writes and long approval histories.
2. Add indexed event time and compound indexes for the most frequent actor/time and event/time queries. Push exact and time predicates into NoSQL. Use a text-search index if nested substring searches exceed the agreed latency budget.
3. Index approval membership by normalized approver and request ID. Page personal history by decision time and request ID. Return summary fields for list screens and fetch details when expanded. Replace dashboard scans with incremental counters.
4. Backfill derived indexes from existing requests and retained audit objects. Use stable keys for retry-safe writes, reconcile missed writes and compare counts and sampled results before switching reads. Keep the retained objects authoritative for integrity checks.
