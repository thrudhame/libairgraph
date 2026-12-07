# Independent seating inputs

`id_seat_vectors` requires `conformance/vectors/id-seating.json`. The independent
reviewer supplies expected values; the implementation never generates them.
Root fields are nonempty `source` and `cases`. Each case has a `name` and kind:

| # | kind | Inputs | Independent expected fields |
|---|---|---|---|
| 1 | xor | left, right: 64-digit hex ids | expected: 64-digit hex distance |
| 2 | class | ip: address string | expected: null for exclusions, otherwise ipv4:8-digit-prefix or ipv6:12-digit-prefix |
| 3 | seating | target: hex id, count: number, peers: [{id:hex,pointer:socket}] | expected: ordered array of ordered member-id arrays |
| 4 | stripe | target, count, peers as seating; writer:hex | expected: ordered selected member ids, one per seat |
| 5 | prefix | key:hex, depth:integer | expected: padded 64-digit hex key, or null for invalid depth |

Include multiple members per class, input permutations, short/empty classes,
real IPv4 /26 and IPv6 /48 edges and all three IPv6 exclusions. Source pointers
and independently worked arithmetic must accompany expected values. All test
source is unrun in this code-first pass; a missing/empty fixture fails closed.
