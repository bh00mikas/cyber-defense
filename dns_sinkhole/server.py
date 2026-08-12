from dnslib.server import DNSServer, BaseResolver
from dnslib import DNSRecord, RR, QTYPE, A
from datetime import datetime
import socket
import time

def load_blacklist():
    with open("blacklist.txt", "r") as file:
        return {
            line.strip().lower()
            for line in file
            if line.strip()
        }


BLOCKED_DOMAINS = load_blacklist()


def write_log(client_ip, domain, status):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open("dns_events.log", "a") as log_file:
        log_file.write(
            f"{timestamp} | {client_ip} | {domain} | {status}\n"
        )


class SimpleDNSResolver(BaseResolver):

    def resolve(self, request, handler):
        qname = str(request.q.qname).rstrip(".").lower()

        client_ip = handler.client_address[0]

        print(f"DNS query received: {qname}")
        print(f"Client IP: {client_ip}")

        if qname in BLOCKED_DOMAINS:
            print(f"BLOCKED: {qname}")

            write_log(client_ip, qname, "BLOCKED")

            reply = request.reply()

            reply.add_answer(
                RR(
                    rname=request.q.qname,
                    rtype=QTYPE.A,
                    rclass=1,
                    ttl=60,
                    rdata=A("127.0.0.1")
                )
            )

            return reply

        print(f"ALLOWED: {qname}")

        write_log(client_ip, qname, "ALLOWED")

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)

        try:
            sock.sendto(
                request.pack(),
                ("8.8.8.8", 53)
            )

            response_data, _ = sock.recvfrom(4096)

            return DNSRecord.parse(response_data)

        finally:
            sock.close()


resolver = SimpleDNSResolver()

server = DNSServer(
    resolver,
    port=5353,
    address="127.0.0.1"
)

print("DNS Sinkhole test server running on 127.0.0.1:5353")
print("Press Ctrl+C to stop.")

server.start_thread()

try:
    while server.isAlive():
        time.sleep(0.1)
except KeyboardInterrupt:
    pass
