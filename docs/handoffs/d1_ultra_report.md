# D1-ULTRA handoff - copy engine, bot detector, copy brain, geo compliance, ML warehouse

- Worker: D1-ULTRA (IT Code Lab parallel batch)
- Branch: `feat/d1-ultra-marathon-core-engines` (from `origin/main` at `d2da45d`)
- Code commit: `f6573d8` (this report is the next commit on the same branch)
- New suite: `python -m pytest tests/ultra_core_engines/ -q` -> **412 passed, 0 failed, 0 skipped, 0 xfailed**
- Full suite (real Postgres 16): `python -m pytest -q` -> **663 passed, 0 failed, 0 skipped, 0 xfailed**
- `tools/check_pr_rules.py`: R1-R12 OK. Hygiene self-check (the D1-MEGA shift readiness scan run on this
  tree): 0 findings in the new files. Every commit carries `[skip ci]`. PR left open. PR #6 / #15 untouched.

## Modules built (5 of 6)
| Module | Files | What |
|---|---|---|
| core_os/copy_engine | sanitizer, pipeline_linter, offer_mapper, clean_mime | CQ1/CQ2 name + fact text; clean -> fill + opt-out footer -> L6 guard last; 1 signal = 1 offer; verified-only peer proof; text/plain MIME, aligned Message-ID, List-Unsubscribe, exact Re:/In-Reply-To/References |
| core_os/bot_detector | reply_splitter, header_scorer, ooo_and_referral, promo_and_bounce | visible vs full body; header + body score with no speed signal (5 s human = 0%); 95/50 thresholds; OOO return + 2 business days (else +7 d); referral contacts; bounce -> own sender -> promo -> referral order |
| core_os/copy_brain | angle_stats, bandit_allocator | positive rate (POSITIVE + QUESTION) per US_UK / IN pool and segment; 30-send minimum; 70/20/10; retire < 1% positive or > 3% opt-out; revenue per angle |
| core_os/geo_compliance | country_rules, send_windows, holidays, pecr | ISO-2 normalizer; US/IN/UK allowlist, ccTLD hold; ZoneInfo windows + golden overlap; computed US/UK/IN holidays; UK PECR freemail block (47 domains); country-scoped benchmark |
| core_os/ml_warehouse | anonymizer, jsonl_exporter | salted HMAC-SHA256 entity hash (salt from env, fail closed); 3 table builders; streaming JSONL with MlPiiLeakError guard |

All 21 modules are under 150 lines; no network, subprocess or provider send imports.

Left out by scope decision: the warm-up engine (core_os/warmup_engine not created), spintax, the spam-trigger word list, and omitting List-Unsubscribe (it is always set instead).

## Notes for the Master Shift merge
- Soft bounces follow the same rule as D1-MEGA: strikes 1-3 back off 4 h / 24 h / 72 h, strike 4 suppresses.
- Bot scores need a header signal AND a body confirmation to reach 95; headers alone cap at 94 (review).
- Numeric dates like 05/01/2027 are never read as OOO return dates (US and IN read them differently).
- Indian lunar-calendar holidays are not hard-coded; pass them per year through `extra`.
- Country tests use synthetic `example.<cc>` host names as data only; every email fixture is on an RFC 2606
  domain or built at run time.
