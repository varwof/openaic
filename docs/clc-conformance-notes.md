# CLC conformance notes: known C / Go / draft divergences

Status: open items recorded for a future draft + Go reference update. None of
these is exercised by the shared conformance corpora today; each is pinned
below with a reproducer so the next revision can decide the intended
behaviour once.

Implementations:

- **C** — `openaic/clc/` (this repository)
- **Go** — `register/semantics` (the CLC reference; owns `CLCRevision`)
- **draft** — `draft-wei-capability-language-core` (CLC-v1)

| # | Surface | C | Go | Draft | Next step |
|---|---------|---|---|-------|-----------|
| 1 | Scheme grammar with several `-v` groups (`a/b-v1-v2`) | rejects | accepts | rejects (§3 prose: a product containing `-v` is invalid) | tighten `capabilitySchemeRE` in Go, or relax §3 if the regex is intended |
| 2 | Embedded `U+0000` inside a params string | raw boundary refuses (`invalid_params_number`) | compares exactly (`"a"` ≠ `"a\u0000b"`) | JSON permits it | decide: length-aware strings in C, or refuse in Go too |
| 3 | RFC 3339 instants with >9 fractional digits | accepts, truncates to nanoseconds | accepts, truncates to nanoseconds | RFC 3339 allows arbitrary digits | aligned (C now mirrors Go) |
| 4 | RFC 3339 zone offsets out of range (`+24:00`, `+00:60`) | refuses | accepts | RFC 3339 requires `00-23`/`00-59` | tighten Go's parse (or normalize explicitly) |
| 5 | `ParseRequirement` trailing bytes after the object | rejects any trailing content after the object | rejects invalid trailing tokens, accepts a second JSON value | closed object | tighten Go to reject a second JSON value after the object |
| 6 | Decision-context integers above 2^53 − 1 (`max_age_sec`, `epoch_id`) | refuses (`context_shape`) | accepts exact int64/uint64 | JSON number | decide whether the carrier must preserve the token or the language bounds these integers |
| 7 | Duplicate object keys in decoded carrier objects (params, bounds, context, sources, action definitions) | refuses fail-closed | `json.Unmarshal` keeps the last value; raw params are refused | raw params are refused (§6.2 step 2) | make every decoder reject duplicate members consistently |

## 1. Scheme grammar

`capabilitySchemeRE = ^[a-zA-Z0-9-]+/[a-zA-Z0-9-]+-v[0-9]+$` backtracks so
`a/b-v1-v2` parses as product `b-v1` plus version `v2`. §3 says the opposite:
"the `-v<major>` suffix is the *last* occurrence of `-v` followed by digits. A
product that itself contains the two-character sequence `-v` is invalid
(`invalid_capability_id`), so `a/b-v1-v2` is rejected rather than parsed two
ways."

The C port implements the prose (first `-v` must be the suffix). Reproducer:

```go
// Go: true; the C clc_scheme_valid("a/b-v1-v2") returns 0.
regexp.MustCompile(`^[a-zA-Z0-9-]+/[a-zA-Z0-9-]+-v[0-9]+$`).MatchString("a/b-v1-v2")
```

## 2. Embedded NUL

`cJSON` stores strings as NUL-terminated C strings, so `"a\u0000b"` and `"a"`
are indistinguishable to every C comparison, while Go strings carry their
length. A grant `{"x":"a"}` would cover an operation `{"x":"a\u0000b"}` in C
and not in Go. The raw params entry point (`clc_validate_raw_params`, §6.2)
therefore refuses decoded U+0000 with `invalid_params_number` (fail-closed).
A decoded-value entry point cannot detect it after the fact.

Reproducer: `clc_entails` with grant `x = "a"` and operation
`x = "a\u0000b"` (C: allow; Go: `params_exceed_grant`).

## 3. Fractional-second precision

Go's `time.Parse(time.RFC3339Nano, ...)` accepts any number of fractional
digits and keeps the first nine; the C parser now truncates to the first nine
digits as well, so `...:00.1234567890Z` is accepted on both sides.

## 4. Zone offset range

Go's parser does not range-check offsets: `+24:00` and `+00:60` parse (and
shift the instant). C refuses them. A strict RFC 3339 reader refuses them.

## 5. Trailing content in requirement JSON

Go's `jsonstrict.Check` scans the whole input as a token stream before
`Decode`: `{...}garbage` fails, `{...}{"x":1}` passes, and the decoder reads
only the first value. C now rejects any non-whitespace content after the
first requirement object (including a second JSON value); Go still accepts a
second JSON value and should be tightened to match the closed-object rule.

## 6. Context integers beyond 2^53 - 1

cJSON carries every JSON number as binary64, so `epoch_id` and `max_age_sec`
values above 2^53 - 1 lose their low bits. Go's `encoding/json` decodes them
exactly into `uint64`/`int64`. The C decoder refuses such values with
`context_shape` instead of silently rounding them; a value that must cross
the boundary with Go needs either a raw-token entry point or a language-level
upper bound.

## 7. Duplicate object members on decoded paths

cJSON preserves duplicate members and `cJSON_GetObjectItemCaseSensitive`
returns the first one, while Go's decoded maps/structs keep the last one.
The C decoders now refuse duplicate members (params/bounds with
`invalid_params_duplicate_key`; context/source/action/digest objects with
their shape code). Go rejects duplicates only in the raw params and
requirement paths (`jsonstrict.Check`); a duplicate in a decoded profile
object is currently last-wins there.
