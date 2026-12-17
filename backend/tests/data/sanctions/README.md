# Pinned copies of the official sanctions lists (test data)

Real published lists, committed so the screening tests run offline and give
the same result every time. Nothing in these files was written or edited by
hand.

| File | Source | Publisher's stamp | SHA-256 of the uncompressed download |
|---|---|---|---|
| `un_consolidated_2026-11-24.xml.gz` | https://scsanctions.un.org/resources/xml/en/consolidated.xml | `dateGenerated="2026-11-24T00:00:06.002Z"` | `cb634fa0ebae0c15e3e4ec162967a98c01af85279d0a9548de55eaa50ab19cda` |
| `ofac_sdn_2026-11-23_first200.xml.gz` | https://sanctionslistservice.ofac.treas.gov/api/download/SDN.XML | `Publish_Date 11/23/2026`, `Record_Count 19629` | full file `6ffb23f8c0b92518f15317010ec1d41a96bda876760690e5c76da8f38221e0a9` |

**The UN file is complete.** It was downloaded on 2026-11-24 and only
gzip-compressed.

**The OFAC file is an excerpt and is not a valid list on its own.** It holds
the first 200 `<sdnEntry>` elements of the 2026-11-23 publication, unaltered,
plus the original header and a closing `</sdnList>`. The header still states
the full `Record_Count` of 19629. That makes it a genuinely truncated
publication, so the tests use it to show the loader refuses one. The full
file is 29.6 MB, too large to commit; the live gate
(`scripts/phase13a_gate.py`) downloads and loads it.

The running system never reads these files. It downloads the current lists
itself (`scripts/refresh_sanctions.py`, or the console).
