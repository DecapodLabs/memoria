# Knowledge datagrams

Target wire contract: [issue #44](https://github.com/DecapodLabs/memoria/issues/44). Not yet release-qualified.

A datagram stores one atomic source-grounded unit of knowledge in at most 256 bytes: a fixed 16-byte header and a variable-length UTF-8 payload of up to 240 bytes. Records are not padded.

| Byte offset | Field | Encoding |
|---:|---|---|
| 0 | Descriptor | u32 little-endian |
| 4 | Presence mask | u16 little-endian |
| 6 | Source ID | u32 little-endian |
| 10 | Temporal context ID | u32 little-endian |
| 14 | Schema version | u8 |
| 15 | Payload length | u8, 0–240 |
| 16 | Knowledge payload | Exact length in UTF-8 bytes |

The [descriptor](metadata.md) encodes node metadata; labels, relationships, source and temporal dictionaries, and original evidence are external Git-managed structures. Node identity remains stable across correction and independent of file position or content hash.

Agents preserve meaning, qualifications, units, scope, and negation. Compound material becomes linked datagrams rather than truncated text. Keep authorized original evidence separately. Semantic compression is not a lossless document codec.

Rust must reject unsupported versions, malformed headers, invalid UTF-8, trailing bytes, invalid references, reserved codes and oversized payloads. Empty payloads require an explicit schema-defined use. Schema changes require explicit migration or refusal, never reinterpretation of older records.
