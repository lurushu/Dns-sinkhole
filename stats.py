"""SQLite sorgu kayıtlarından terminal istatistik tablosu üretir."""

from __future__ import annotations

import argparse
import contextlib
import sqlite3
import sys
from pathlib import Path

from config import DEFAULT_CONFIG, load_config


def collect(path: Path, top: int = 15) -> dict:
    with contextlib.closing(sqlite3.connect(path)) as db:
        total, blocked, local, cached, failed, latency = db.execute(
            "SELECT COUNT(*), "
            "COALESCE(SUM(status = 'BLOCKED'), 0), "
            "COALESCE(SUM(status = 'LOCAL'), 0), "
            "COALESCE(SUM(cached), 0), "
            "COALESCE(SUM(rcode = 2), 0), "
            "COALESCE(AVG(latency_ms), 0) FROM queries"
        ).fetchone()
        statuses = db.execute(
            "SELECT status, COUNT(*) FROM queries GROUP BY status ORDER BY COUNT(*) DESC"
        ).fetchall()
        top_blocked = db.execute(
            "SELECT domain, COUNT(*) AS hits FROM queries WHERE status = 'BLOCKED' "
            "GROUP BY domain ORDER BY hits DESC, domain LIMIT ?",
            (top,),
        ).fetchall()

    resolvable = total - blocked - local  # önbelleğe yalnızca çözülmesi gereken sorgular bakar
    return {
        "total": total,
        "blocked": blocked,
        "block_rate": 100 * blocked / total if total else 0.0,
        "cached": cached,
        "cache_hit_rate": 100 * cached / resolvable if resolvable else 0.0,
        "failed": failed,
        "avg_latency_ms": latency,
        "statuses": statuses,
        "top_blocked": top_blocked,
    }


def table(headers: list[str], rows: list[tuple]) -> str:
    cells = [[str(v) for v in row] for row in rows]
    widths = [max(len(str(h)), *(len(r[i]) for r in cells), 0) if cells else len(str(h))
              for i, h in enumerate(headers)]
    line = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def render(values) -> str:
        return "|" + "|".join(f" {str(v):<{w}} " for v, w in zip(values, widths)) + "|"

    return "\n".join([line, render(headers), line, *(render(r) for r in cells), line])


def report(data: dict) -> str:
    summary = table(["Metrik", "Değer"], [
        ("Toplam sorgu", data["total"]),
        ("Engellenen", data["blocked"]),
        ("Engelleme oranı", f"%{data['block_rate']:.1f}"),
        ("Önbellekten yanıtlanan", data["cached"]),
        ("Önbellek isabet yüzdesi", f"%{data['cache_hit_rate']:.1f}"),
        ("Çözülemeyen (SERVFAIL)", data["failed"]),
        ("Ortalama gecikme", f"{data['avg_latency_ms']:.2f} ms"),
    ])
    parts = [summary]
    if data["statuses"]:
        parts.append(table(["Durum", "Adet"], data["statuses"]))
    if data["top_blocked"]:
        ranked = [(i, domain, hits) for i, (domain, hits) in enumerate(data["top_blocked"], 1)]
        parts.append("En çok engellenen alan adları\n" + table(["#", "Alan adı", "Adet"], ranked))
    return "\n\n".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description="DNS sinkhole istatistikleri.")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="config.yaml yolu")
    args = parser.parse_args()
    sys.stdout.reconfigure(errors="replace")

    path = load_config(args.config).database_path
    if not path.is_file():
        print(f"Henüz kayıt yok: {path} bulunamadı.")
        return 1
    print(report(collect(path)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
