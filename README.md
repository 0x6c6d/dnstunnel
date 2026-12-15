# dnstunnel

A minimal DNS tunnel in C. The client encodes a message as base32, hides it in
the QNAME of a TXT query for `<payload>.t.htons.de`, and the server decodes it
and echoes the payload back in the TXT answer.

## Build

```sh
gcc -std=c11 -Wall -Wextra -O2 -o client client.c proto.c
gcc -std=c11 -Wall -Wextra -O2 -o server server.c proto.c
```

## Usage

Start the server (default port 5353, or pass one):

```sh
./server 5353
```

Send a message through it:

```sh
./client "hello dns tunnel" 127.0.0.1:5353
```

Or query it by hand with dig:

```sh
dig @127.0.0.1 -p 5353 TXT nbswy3dpebsg44zaor2w43tfnq.t.htons.de
```

The server logs what it receives, decodes the base32 payload, and answers with
a TXT record containing the decoded bytes:

```
listening on udp port 5353
55 bytes from 127.0.0.1:34050
payload: nbswy3dpebsg44zaor2w43tfnq (26 chars)
decoded: 16 bytes | 68656c6c6f20646e732074756e6e656c | hello dns tunnel
answer: ttl=60 tc=0 text=16 bytes
sent 84 bytes to 127.0.0.1:34050
```

## Wire format

- plain UDP, one DNS query in, one DNS response out, no state kept between
  packets
- QNAME: `<base32 payload labels>.t.htons.de`, payload split into 63-byte
  labels, lowercase `a-z2-7` alphabet, no `=` padding
- QTYPE TXT (16), QCLASS IN (1); anything else gets REFUSED
- response: id echoed, QR=1, AA=1, RD echoed, RCODE 0, question copied verbatim,
  one TXT answer with TTL 60 and a `0xC00C` name pointer

## Limits

- max payload: 146 bytes (`MAXPAYLOAD`), the rest of the 255-byte QNAME is the
  suffix
- max TXT data: 224 bytes (`MAXTXT`), split into length-prefixed character
  strings of at most 255 bytes
- response budget: 512 bytes (no EDNS(0)); if the answer does not fit, TC=1 is
  set and the answer section is dropped

## Files

- `client.c` – builds the query from the command line, sends it, exits
- `server.c` – parses the query, decodes the payload, builds and sends the answer
- `proto.c` / `proto.h` – shared helpers: port/target parsing, base32 encode and
  decode, qname walking, error replies
