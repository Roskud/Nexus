#!/usr/bin/env python3
"""Сводит results/*.jsonl в markdown-таблицу (медиана по повторам)."""
import json
import statistics
import sys
from collections import defaultdict

rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip().startswith("{")]
groups = defaultdict(list)
for r in rows:
    groups[(r["label"], r["sfu"])].append(r)

order_sfu = ["str0m", "webrtcrs", "mediasoup"]
labels = []
for r in rows:
    if r["label"] not in labels:
        labels.append(r["label"])


def med(rs, k):
    return statistics.median(r[k] for r in rs)


print("| Сценарий | SFU | Повторов | Пакетов/с на выходе | Потери, % | Задержка p50 / p99, мс | CPU, % ядра | RSS сред. / пик, МБ | Дрейф RSS, МБ | Вход, макс. мс |")
print("|---|---|---|---|---|---|---|---|---|---|")
for lab in labels:
    for sfu in order_sfu:
        rs = groups.get((lab, sfu))
        if not rs:
            continue
        drift = med(rs, "rss_last_kb") - med(rs, "rss_first_kb")
        print(
            f"| {lab} | {sfu} | {len(rs)} | {med(rs, 'pps_out'):.0f} | {med(rs, 'loss_pct'):.2f} | "
            f"{med(rs, 'lat_p50_us') / 1000:.2f} / {med(rs, 'lat_p99_us') / 1000:.2f} | {med(rs, 'cpu_pct'):.1f} | "
            f"{med(rs, 'rss_avg_kb') / 1024:.1f} / {med(rs, 'rss_max_kb') / 1024:.1f} | {drift / 1024:+.1f} | {med(rs, 'connect_max_ms'):.0f} |"
        )
