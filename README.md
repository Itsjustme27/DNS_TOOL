# DNS Query Tool — Build Notes
> Built in C from scratch. No DNS libraries. Raw UDP socket to port 53.
> Author: itsjustme | MX Linux | SOC L1 Analyst

---

## What This Tool Does

Manually constructs a raw DNS query packet byte by byte, sends it via UDP to `8.8.8.8:53`, receives the response, parses the answer section, and extracts resolved IP addresses and TTLs. Also detects NXDOMAIN via RCODE bit masking.

---

## 1. DNS Packet Structure Theory

### The Header — 12 bytes, always

Every DNS packet starts with a fixed 12-byte header. In Wireshark this is the first thing highlighted when you click a DNS query.

```
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                  Transaction ID                  |  2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                     Flags                        |  2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                   Questions                      |  2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                  Answer RRs                      |  2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                 Authority RRs                    |  2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                Additional RRs                    |  2 bytes
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

| Field | Value in Query | Meaning |
|---|---|---|
| Transaction ID | `0xAAAA` (arbitrary) | Echoed back in response so your OS matches reply to query |
| Flags | `0x0100` | RD bit set — Recursion Desired |
| Questions | `0x0001` | One question being asked |
| Answer RRs | `0x0000` | Zero answers — this is a query, not a response |
| Authority RRs | `0x0000` | Zero |
| Additional RRs | `0x0000` | Zero |

### The Flags Field — `0x0100`

In a query you send `0x0100`. The `1` in the high byte is the **RD bit** (Recursion Desired) — telling the resolver "go find the full answer, don't just tell me what you know locally."

In a response, `8.8.8.8` sends back `0x8180`:
- Bit 15 = `1` — this is a Response
- `0x80` in low byte — Recursion Available confirmed

### The Question Section

Follows immediately after the 12-byte header. Contains the domain name in **wire format** plus QTYPE and QCLASS.

**Wire format — label encoding:**
DNS doesn't transmit dots. It uses length-prefixed labels:

```
google.com  →  06 67 6f 6f 67 6c 65 03 63 6f 6d 00
               ^                  ^              ^
               6, "google"        3, "com"       null terminator
```

Each label is: `[1 byte length][label bytes]`. A `0x00` byte terminates the name.

After the name:
- **QTYPE** `0x0001` — A record (IPv4 address)
- **QCLASS** `0x0001` — IN (Internet)

### The Answer Section (in responses)

Each Resource Record (RR) in the answer section:

```
[name:     2 bytes]  — usually 0xc00c compression pointer
[type:     2 bytes]  — 0x0001 = A record
[class:    2 bytes]  — 0x0001 = IN
[TTL:      4 bytes]  — seconds to cache this record
[rdlength: 2 bytes]  — byte length of the data that follows
[rdata:    N bytes]  — the actual IP address (4 bytes for A record)
```

**Compression pointer `0xc00c`:** DNS avoids repeating domain names. The top two bits `0xC0` signal "this is a pointer". The second byte `0x0c` = offset 12 — pointing back to the name in the question section.

### RCODE — Response Code

Bottom 4 bits of the flags field in a response. Mask with `& 0x000F`.

| RCODE | Meaning |
|---|---|
| `0` | No error |
| `1` | Format error |
| `2` | Server failure |
| `3` | **NXDOMAIN** — name does not exist |
| `5` | Refused |

---

## 2. Code Walkthrough

### Key concept — byte order

DNS is a network protocol and transmits integers **big-endian** (most significant byte first). x86 Linux is **little-endian**. Always use:

- `htons()` — host to network, 2-byte integers (headers, ports)
- `htonl()` — host to network, 4-byte integers (TTL)
- `ntohs()` / `ntohl()` — reverse, for reading responses

### struct dns_header

```c
struct dns_header {
    uint16_t id;       // Transaction ID — 2 bytes
    uint16_t flags;    // Query flags — 2 bytes
    uint16_t qdcount;  // Number of questions — 2 bytes
    uint16_t ancount;  // Number of answers — 2 bytes
    uint16_t nscount;  // Number of authority records — 2 bytes
    uint16_t arcount;  // Number of additional records — 2 bytes
};
// 6 × uint16_t = 6 × 2 bytes = 12 bytes exactly
```

`uint16_t` from `<stdint.h>` guarantees exactly 2 bytes regardless of platform.

### build_header()

```c
void build_header(uint8_t *buf) {
    // Cast buffer start to dns_header pointer — not copying, just reinterpreting the memory
    struct dns_header *h = (struct dns_header *)buf;

    h->id      = htons(0xAAAA);  // arbitrary transaction ID
    h->flags   = htons(0x0100);  // standard query, recursion desired
    h->qdcount = htons(1);       // one question
    h->ancount = 0;              // no answers in a query
    h->nscount = 0;
    h->arcount = 0;
}
```

### encode_domain()

Converts `"google.com"` to DNS wire format. Walks the string, writes length byte before each label, writes `0x00` terminator at the end, then appends QTYPE and QCLASS.

```c
int encode_domain(uint8_t *buf, int offset, const char *domain) {
    int label_len_pos;
    int label_len = 0;

    label_len_pos = offset;  // reserve space for first label length
    offset++;

    for (int i = 0; domain[i] != '\0'; i++) {
        if (domain[i] == '.') {
            buf[label_len_pos] = label_len;  // fill in the length we counted
            label_len = 0;
            label_len_pos = offset;          // reserve space for next label length
            offset++;
        } else {
            buf[offset] = domain[i];
            offset++;
            label_len++;
        }
    }

    buf[label_len_pos] = label_len;  // fill in final label length
    buf[offset++] = 0x00;            // null terminator

    buf[offset++] = 0x00; buf[offset++] = 0x01;  // QTYPE: A record
    buf[offset++] = 0x00; buf[offset++] = 0x01;  // QCLASS: IN

    return offset;
}
```

### Socket setup

```c
int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
// AF_INET    = IPv4
// SOCK_DGRAM = UDP (SOCK_STREAM would be TCP)
// IPPROTO_UDP = explicit UDP

// 5 second receive timeout — without this recvfrom() blocks forever
struct timeval timeout;
timeout.tv_sec  = 5;
timeout.tv_usec = 0;
setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

// Destination — 8.8.8.8:53
struct sockaddr_in dest;
memset(&dest, 0, sizeof(dest));
dest.sin_family      = AF_INET;
dest.sin_port        = htons(53);
dest.sin_addr.s_addr = inet_addr("8.8.8.8");
```

### parse_response()

```c
void parse_response(uint8_t *response, int recv_len) {
    struct dns_header *h = (struct dns_header *)response;

    // Check RCODE first — bottom 4 bits of flags
    uint8_t rcode = ntohs(h->flags) & 0x000F;
    if (rcode == 3) { printf("NXDOMAIN - domain does not exist.\n"); return; }
    if (rcode != 0) { printf("DNS ERROR - RCODE %d\n", rcode); return; }

    int answers = ntohs(h->ancount);

    // Skip question section — walk past the name and QTYPE/QCLASS
    int offset = 12;
    while (response[offset] != 0x00) offset += response[offset] + 1;
    offset++;    // skip null terminator
    offset += 4; // skip QTYPE + QCLASS

    // Parse each answer record
    for (int i = 0; i < answers; i++) {
        // Skip name — usually a 2-byte compression pointer
        if ((response[offset] & 0xC0) == 0xC0) offset += 2;
        else { while (response[offset] != 0x00) offset += response[offset] + 1; offset++; }

        uint16_t type     = ntohs(*(uint16_t *)(response + offset)); offset += 2;
        uint16_t class    = ntohs(*(uint16_t *)(response + offset)); offset += 2;
        uint32_t ttl      = ntohl(*(uint32_t *)(response + offset)); offset += 4;
        uint16_t rdlength = ntohs(*(uint16_t *)(response + offset)); offset += 2;

        if (type == 1 && rdlength == 4) {
            struct in_addr addr;
            memcpy(&addr, response + offset, 4);
            printf("Resolved IP: %s\n", inet_ntoa(addr));
            printf("TTL        : %u seconds\n", ttl);
        }
        offset += rdlength;
    }
}
```

---

## 3. SOC Relevance — Threat Hunting Context

### What a legitimate DNS exchange looks like at the byte level

You've now seen it firsthand:
- Query flags: `0x0100` — RD bit set, everything else zero
- Response flags: `0x8180` — Response bit + Recursion Available, RCODE 0
- One question echoed back, one or more A records in the answer section

Anything that deviates from this pattern is worth investigating.

### NXDOMAIN floods — DGA detection

**What you saw:** `nonexistentdomain123546.com` returned `RCODE 3` with 0 answers.

**In the wild:** DGA (Domain Generation Algorithm) malware generates hundreds of random domain names and queries them trying to reach a C2 server. Only the attacker knows which random domain is live that day.

**What to hunt:** A single internal host generating dozens of NXDOMAIN responses per minute. In FortiGate logs: `proto=17 dport=53` with no corresponding successful resolution. In your SIEM: spike in `RCODE=3` from one source IP.

### TTL as an indicator

- **TTL of 0 or very low (under 60s):** Fast-flux DNS. The attacker rotates IPs constantly to evade blocklists. Common in phishing infrastructure.
- **TTL unusually high:** Could indicate a poisoned cache entry trying to persist.
- **Legitimate CDNs** like Google (`google.com`) often have TTLs of 60–300 seconds.

### Multiple A records in one response

You saw this with `tryhackme.com` — 2 IPs, same TTL. Legitimate load balancing.

In a threat context, a response with many IPs all rotating rapidly = fast-flux botnet infrastructure.

### DNS tunnelling

DNS was designed for small queries and responses. A legitimate A record response is 44–100 bytes. If you see DNS responses in the kilobytes, or queries for very long subdomains like:

```
aGVsbG8gd29ybGQ.exfil.attacker.com
```

That's data being smuggled out encoded as a subdomain. Tools like `iodine` do exactly this. The query looks like DNS to a firewall but the subdomain is base64-encoded payload.

### proto=17 dport=53 in FortiGate logs

You now know exactly what that traffic contains at the packet level. When you see it in logs you can mentally reconstruct: 12-byte header, wire-format domain name, QTYPE, QCLASS — all in a single UDP datagram to port 53.

---

## 4. What to Build Next

### Immediate extensions to this tool

| Feature | What to do | Why it matters |
|---|---|---|
| CNAME support | Handle QTYPE `0x0005` in parser | Many domains resolve through CNAME chains |
| MX records | Change QTYPE to `0x000F` | Mail server enumeration — common in recon |
| TXT records | QTYPE `0x0010` | SPF/DMARC records live here, also used for DNS tunnelling |
| Multiple resolvers | Accept resolver IP as argv[2] | Compare `8.8.8.8` vs `1.1.1.1` vs local resolver |
| RCODE logging | Log every query/response RCODE to a file | Build your own mini DNS audit log |

### Bigger projects to grow into

- **Passive DNS logger** — capture all DNS traffic on an interface using `libpcap`, log query/response pairs. Essentially a lightweight version of what enterprise tools do.
- **NXDOMAIN rate detector** — count NXDOMAIN responses per source IP over a time window. If threshold exceeded, alert. This is real DGA detection logic.
- **DNS response validator** — compare the response you get from `8.8.8.8` vs your local resolver. Discrepancies could indicate DNS poisoning.

### TryHackMe paths that connect to this

- **Jr Penetration Tester** — DNS enumeration with `dnsenum`, `dig`, `nslookup`. You now understand what those tools do under the hood.
- **SOC Level 1** — Network analysis modules. Every PCAP you open from now on, you can read the DNS bytes directly.

---

## Build & Run

```bash
# Compile
gcc -o dns_tool dns_tool.c

# Query a domain
./dns_tool google.com
./dns_tool tryhackme.com

# Test NXDOMAIN detection
./dns_tool nonexistentdomain123456.com

# Ignore the binary in git
echo "dns_tool" >> .gitignore
```

---

*Built session by session. Every byte understood before it was typed.*
