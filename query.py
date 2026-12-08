"""Sunucuyu istenen portta sorgulayan küçük test aracı (nslookup/dig yerine).

Örnek: python query.py g.doubleclick.net --port 5354 --type AAAA
"""

from __future__ import annotations

import argparse
import socket
import sys

from dns_packet import TYPE_NAMES, DNSParseError, DNSQuery, DNSResponse, type_name

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def main() -> int:
    types = {name: number for number, name in TYPE_NAMES.items() if name != "OPT"}
    parser = argparse.ArgumentParser(description="Yerel DNS sunucusunu sorgular.")
    parser.add_argument("name", help="alan adı")
    parser.add_argument("--type", default="A", type=str.upper, choices=sorted(types))
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5353)
    args = parser.parse_args()

    query = DNSQuery.create(args.name, types[args.type], edns=True)
    family = socket.AF_INET6 if ":" in args.server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(8)
            sock.connect((args.server, args.port))
            sock.send(query.build())
            response = DNSResponse.parse(sock.recv(65535))
    except (OSError, DNSParseError) as error:
        print(f"Yanıt alınamadı: {error}")
        return 1

    print(f"{args.name} {args.type} → {RCODES.get(response.rcode, response.rcode)}"
          + (" (kesik yanıt)" if response.truncated else ""))
    for record in response.answers:
        value = record.value if record.value is not None else record.rdata.hex()
        print(f"  {record.name}  {record.ttl}  {type_name(record.rtype)}  {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
