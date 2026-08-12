from dnslib import DNSRecord

query = DNSRecord.question("malware-test.example")

response = query.send(
    "127.0.0.1",
    5353,
    timeout=5
)

dns_response = DNSRecord.parse(response)

print(dns_response)