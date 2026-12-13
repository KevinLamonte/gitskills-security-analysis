# Dataset and census input integrity

Dataset: https://zenodo.org/records/21875637. File: `agent_skills_release.db`. Exact size: 44,388,249,600 bytes.

On 13 December 2026, terminal output supplied by the researcher recorded these digests on ENUCC. The database MD5 matches the previously recorded download digest; the publisher record has not been independently retrieved in this packaging pass. The plan SHA-256 matches `results/final_census_aggregation.txt`; the population SQLite digest also matches the recorded digest in `docs/REPRODUCTION.md` (attributed there to the preparation log). The two JSON digests are newly recorded, not historical matches.

MD5: `b058631fb1926efac6e82a4706646742`

| File | SHA-256 |
|---|---|
| `agent_skills_release.db` | `062d14bdbd00befde4b26451de43745e8d911bfc6f2a0b67b94e16da469b7d09` |
| `codeql_plan.sqlite` | `1371dd4e9170b2cd1c2b7576866e151c027757cd94962a04d626613d2d1be7d3` |
| `codeql_plan.json` | `89f1248dc4cafa258eb0148f0d86a6b8b7afa46081264b3e2bc1bbe4b56688f2` |
| `codeql_population.sqlite` | `101e3d92071ffb6734e9a97657283b4a09c818b241f0502380b659c406d14bb9` |
| `codeql_population.json` | `05d5f64b99c136f1c999fe1f079319fb9385d7cbc92205c0c4d706fa8fdd6a67` |

The dataset and four planning files are external inputs, last observed in ENUCC scratch storage on 13 December 2026. A separate permanent backup was excluded from this task at the researcher's request. Scratch retention and future accessibility are not guaranteed.

To check the existing inputs, change to their directory and run `sha256sum -c /path/to/repository/docs/external-inputs.sha256`. This reads the files but does not modify them.
