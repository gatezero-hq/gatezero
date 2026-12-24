# ActionReceipt v1 — open specification

| | |
| --- | --- |
| **Status** | Draft for external review (MCP Security IG, OWASP). Describes the format `gatezero-core@0.3.3` emits. |
| **Format version** | `receiptVersion: "1.0"` |
| **Signature domain** | `gatezero-receipt-v1\n` |
| **JSON Schema** | [`schemas/action-receipt-v1.schema.json`](../schemas/action-receipt-v1.schema.json) (draft 2020-12) |
| **Reference implementation** | [`src/receipts/receipt.ts`](../src/receipts/receipt.ts), [`src/utils/canonical.ts`](../src/utils/canonical.ts), exported as `gatezero-core/verify` |
| **Contract test** | [`tests/receipts/receipt-contract.test.ts`](../tests/receipts/receipt-contract.test.ts): real emitted receipts, this document, the schema and the reference verifier are checked against each other on every test run |

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. What a receipt proves

An ActionReceipt is a compact, self-contained JSON object, signed with Ed25519, stating that **one GateZero gateway authorized and executed one tool call**:

- **What ran:** `server`, `tool`, a SHA-256 commitment to the exact arguments (`argsHash`) and to the result as delivered (`resultHash`).
- **Why it was allowed:** the hash of the exact policy file (`policyHash`), the rule that matched (`matchedRuleId`) and its `effect`. For a human approval, the approver and the argument hash that approval was bound to.
- **Who initiated it:** the verified delegation chain, if any.
- **Its consequences:** committed spend, reversibility, the accountable owner, and a sealed compensation plan when one exists.
- **Information flow:** whether the agent session was carrying untrusted content, where that content came from, and who declassified it.
- **Where it is logged:** the sequence number and entry hash of the matching record in the gateway's hash-chained audit log.

**Trust model.** A verifier needs only the gateway's Ed25519 public key. It does not trust the agent, the LLM, the transport, or any GateZero service, and it makes no network calls. A valid receipt proves that *the holder of that key signed these statements*. It does not prove that the downstream server behaved correctly, and it does not prove that the gateway's operator configured a sensible policy. `policyHash` lets you check the second point against a policy file you trust.

## 2. When receipts exist and how they travel

- **Who gets one:** a receipt is issued only for a call GateZero actually **executed**, either `allow` by policy or `require_approval` granted by a human. Denied calls get no receipt, and gateways without a signing key never issue them.
- **Issuance can fail:** the call has already run and been audited, so the result is returned without a receipt and the failure is logged. **The absence of a receipt is not evidence of anything** (not of a denial, and not of a non-execution).
- **MCP:** the receipt is the object at `result._meta.gatezero.receipt` of the `CallToolResult`. The gateway removes any `_meta.gatezero` that a downstream server tried to set, so only GateZero can place a receipt there.
- **A2A:** the HTTP response header `X-GateZero-Receipt` carries `base64url(UTF-8(JSON text of the receipt))`, unpadded. The JSON text is not required to be canonical.
- **Files:** a bare receipt, or a whole `CallToolResult` carrying one (see §10).

## 3. Data model

A receipt is a JSON object. **Unknown members MUST be rejected** at every level except inside `compensationPlan.arguments`.

Lexical rules used below:

- **hex64:** exactly 64 lowercase hex characters (`^[0-9a-f]{64}$`), a SHA-256 digest.
- **uuid:** lowercase canonical UUID (`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).
- **isoUtc:** `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`. Only this shape is checked, not calendar validity.
- **text(n):** a string of 1 to n Unicode code points.
- **integer:** a JSON number with no fractional part, within the IEEE-754 safe range (±9007199254740991).
- **currency:** `^[A-Z]{3}$`.

### 3.1 Top-level fields

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `receiptVersion` | `"1.0"` | yes | Format version. Any other value MUST be rejected. |
| `receiptId` | uuid | yes | Unique id of this receipt. |
| `requestId` | uuid | yes | Gateway request id. Equals the `requestId` of the linked audit entry. |
| `issuedAt` | isoUtc | yes | When the gateway signed the receipt (gateway clock). |
| `server` | text(64) | yes | Downstream server id. For A2A, the peer id. |
| `tool` | text(256) | yes | Tool name. For A2A, `a2a/<method>[/<skill>]`. |
| `argsHash` | hex64 | yes | `SHA-256(JCS(arguments))`, see §6. |
| `resultHash` | hex64 | yes | `SHA-256(JCS(result))`, see §6. |
| `isError` | boolean | yes | The downstream call returned an error result. |
| `policyHash` | hex64 | yes | SHA-256 of the exact bytes of the policy file that authorized the call. |
| `matchedRuleId` | text(128) | yes | Id of the authorizing policy rule. |
| `effect` | `"allow"` \| `"require_approval"` | yes | `allow`: authorized by policy alone. `require_approval`: authorized by a human. |
| `approval` | object (§3.2) | conditional | Present if and only if `effect` is `require_approval`. |
| `delegation` | object (§3.3) | no | Verified delegation chain that initiated the call. |
| `spend` | object (§3.4) | no | Amount committed against the budget for this call. |
| `integrity` | `"trusted"` \| `"untrusted"` | no | Integrity of the agent session including this call's own output, so a call to an untrusted source is itself reported `untrusted`. |
| `taintSources` | array (§3.5), ≤ 32 | conditional | Provenance of the untrusted content. Non-empty if `integrity` is `untrusted`, otherwise absent or empty. |
| `declassifiedBy` | text(128) | no | The approver who released a call made from an untrusted session. |
| `reversibility` | `"reversible"` \| `"compensable"` \| `"irreversible"` | no | How the action can be undone. |
| `accountability` | object (§3.6) | no | Who answers for the call, and up to what amount. |
| `compensationPlan` | object (§3.7) | no | Sealed compensating action (successful compensable calls only). |
| `auditSeq` | integer ≥ 1 | yes | `seq` of the linked audit entry (the one recording the execution result). |
| `auditEntryHash` | hex64 | yes | `entryHash` of that audit entry. |
| `keyId` | `^[0-9a-f]{16}$` | yes | Signing-key fingerprint, see §7. |
| `signature` | `^[A-Za-z0-9_-]{86}$` | yes | Ed25519 signature, unpadded base64url, see §7. |

Optional fields are omitted when unused. They are never `null`. A receipt that marks an optional field `null` is invalid.

Receipts that current gateways emit always include `integrity` and `reversibility`. Both fields are optional only because receipts from earlier releases (still `"1.0"`) predate them.

### 3.2 `approval`

| Field | Type | Meaning |
| --- | --- | --- |
| `approvalId` | `^[0-9a-f]{32}$` | Id of the single-use approval. |
| `approverId` | text(128) | Who approved. |
| `approvedAt` | isoUtc | When (approval-store clock; no ordering relative to `issuedAt` is guaranteed). |
| `argsHash` | hex64 | The argument hash the approval was bound to. MUST equal the receipt's `argsHash`. |

All four are required.

### 3.3 `delegation`

| Field | Type | Meaning |
| --- | --- | --- |
| `rootPrincipal` | text(256) | The human or organization at the root of the chain. |
| `subject` | text(256) | The agent that made the call (the last link). |
| `depth` | integer 0–16 | Number of re-delegations below the root grant. |
| `chainPath` | array of text(256), 1–17 items | Principals from root to subject. |

All four are required. The chain itself is verified by the gateway before the call. The receipt records its outcome; it does not include the delegation tokens.

### 3.4 `spend`

Both required: `amountMinor` (integer ≥ 0, in currency minor units, e.g. cents) and `currency`.

### 3.5 `taintSources[]` items

All required: `tool` (text(256)), `server` (text(256)), `requestId` (text(256)), `labels` (≤ 16 strings of 1–64 code points matching `^[A-Za-z0-9][A-Za-z0-9_.:-]*$`) and `timestamp` (isoUtc). These are names and ids only, never content.

### 3.6 `accountability`

`owner` (text(128)) is required. `liabilityCapMinor` (integer ≥ 0) and `currency` MUST appear together or not at all.

### 3.7 `compensationPlan`

All required: `server` (text(64)), `tool` (text(256)), `arguments` (a JSON object whose member names are 1–64 code points; values are arbitrary JSON), `argumentsHash` (hex64 = `SHA-256(JCS(arguments))`) and `expiresAt` (isoUtc). The gateway caps `arguments` at 8 KiB of canonical JSON.

## 4. Consistency rules

### 4.1 Structural (also expressed in the JSON Schema)

- **C1:** `effect = "require_approval"` ⇒ `approval` is present.
- **C2:** `effect = "allow"` ⇒ `approval` is absent.
- **C3:** `integrity = "untrusted"` ⇒ `taintSources` is present and non-empty. Otherwise `taintSources` is absent or empty.
- **C4:** `declassifiedBy` present ⇒ `integrity = "untrusted"` and `approval` is present.
- **C5:** `compensationPlan` present ⇒ `reversibility = "compensable"` and `isError = false`.

### 4.2 Semantic (not expressible in JSON Schema: verifiers MUST check these in code)

- **S1:** `approval.argsHash` equals `argsHash`: the human approved exactly these arguments.
- **S2:** `declassifiedBy` equals `approval.approverId`.
- **S3:** `compensationPlan.server` equals `server`.
- **S4:** `compensationPlan.argumentsHash` equals `SHA-256(JCS(compensationPlan.arguments))`.
- **S5:** `delegation.chainPath[0]` equals `rootPrincipal`, the last element equals `subject`, and the length is `depth + 2`.

**A receipt that passes the JSON Schema but fails S1–S5 is invalid.** The contract test proves that "JSON Schema + S1–S5" accepts exactly what the reference verifier accepts.

## 5. Canonicalization (JCS)

`JCS(v)` is the canonical JSON form from [`src/utils/canonical.ts`](../src/utils/canonical.ts). For JSON data it produces the same bytes as **RFC 8785 (JSON Canonicalization Scheme)**:

- **Key order:** object members are sorted by key, compared as UTF-16 code units, recursively.
- **No whitespace:** none outside strings.
- **Strings and numbers:** serialized as ECMAScript `JSON.stringify` does. Strings are minimally escaped (`\"`, `\\`, `\b \f \n \r \t`, other control characters as `\u00xx` in lowercase hex); everything else is literal UTF-8. Numbers use the ECMAScript shortest round-trip form; `-0` becomes `0`.
- **Encoding:** the output is encoded as UTF-8 before hashing or signing.
- **Rejected inputs (fail closed):** `NaN`, `±Infinity`, non-plain objects, cycles and nesting deeper than 256 levels. The producer never signs such a value.

In a receipt, every number except those inside `compensationPlan.arguments` is an integer, and every member name is ASCII. **Any JSON library that sorts keys and emits compact output therefore reproduces JCS for the receipt body**, as long as non-ASCII strings are written as literal UTF-8 rather than `\u` escapes (Python's `ensure_ascii=False`).

For `compensationPlan.arguments`, and for computing `argsHash` and `resultHash` over arbitrary data, implementers SHOULD use a real RFC 8785 library. Floats such as `1e-7` (Python writes `1e-07`) and keys outside the Basic Multilingual Plane sort differently under naive serializers.

## 6. Hashes

| Hash | Preimage |
| --- | --- |
| `argsHash` | `JCS(arguments)`. For MCP, the `params.arguments` object of the authorized `tools/call` (`{}` if absent), as sent by the agent: the raw values, not the redacted audit copy. For A2A, the JSON-RPC `params`. |
| `resultHash` | For MCP, `JCS(result')`, where `result'` is the `CallToolResult` exactly as delivered to the agent (after credential scrubbing) with `_meta.gatezero` removed, and `_meta` removed entirely if that leaves it empty. Any other `_meta` content is committed to. For A2A, `JCS(response body)`, the JSON-RPC response object as sent. |
| `policyHash` | The raw bytes of the policy file, not canonicalized. |
| `compensationPlan.argumentsHash` | `JCS(compensationPlan.arguments)`. |
| `auditEntryHash` | The linked audit entry's own `entryHash` (see [audit-and-receipts.md](audit-and-receipts.md)). |

All hashes are lowercase hex SHA-256. Compare hashes in **constant time**.

## 7. Signature and key identity

- **Message:** `UTF-8("gatezero-receipt-v1\n" + JCS(receipt without the signature member))`. Every other member, including `keyId` and `receiptVersion`, is signed. Removing an optional member changes the message, so stripping a field breaks the signature.
- **Algorithm:** pure Ed25519 (RFC 8032), not Ed25519ph, with no context string.
- **Encoding:** `signature` is the 64-byte signature as unpadded base64url (86 characters). Verifiers MUST decode it, require exactly 64 bytes, and require that re-encoding those bytes reproduces the string exactly. This rejects non-canonical encodings, whose unused trailing bits are not zero.
- **Domain separation:** the prefix `gatezero-receipt-v1\n` differs from GateZero's audit-entry, checkpoint and delegation signature domains, so none of those signatures can pass as a receipt signature.
- **`keyId`:** the first 16 lowercase hex characters of `SHA-256(DER SubjectPublicKeyInfo of the Ed25519 public key)`. The key is distributed as an SPKI PEM (`-----BEGIN PUBLIC KEY-----`). For a raw 32-byte Ed25519 key `K`, the SPKI DER is the 12 bytes `30 2a 30 05 06 03 2b 65 70 03 21 00` followed by `K`.

## 8. Verification algorithm (language-agnostic)

Input: the receipt as **JSON text**, and the gateway's public key, which you obtained out of band. Optionally also the arguments you believe were executed, and the result you received. Perform the steps in order and stop at the first failure. **Every failure rejects the receipt** (there are no warnings and no partial acceptance), and a verifier MUST NOT throw past its caller or "repair" a receipt (re-sort, drop unknown members, trim) before checking it.

1. **Parse.** Parse the JSON text strictly. The value MUST be an object. Verifiers SHOULD reject duplicate member names. (The reference verifier works on already-parsed values, where the last duplicate wins, so it cannot detect them; producers never emit duplicates.) → `INVALID_RECEIPT`
2. **Version.** `receiptVersion` MUST be exactly the string `"1.0"`. → `INVALID_RECEIPT`
3. **Structure.** Validate against `schemas/action-receipt-v1.schema.json`. This covers all of §3 and C1–C5, and rejects unknown members. → `INVALID_RECEIPT`
4. **Semantics.** Check S1–S5. → `INVALID_RECEIPT`
5. **Key.** Load the public key. It MUST be Ed25519 SPKI. A private key MUST be refused. → `INVALID_KEY`
6. **Key id.** Compute `keyId` as in §7 and compare it to the receipt's `keyId`. → `KEY_MISMATCH`
7. **Signature.** Decode the signature as in §7, build the message as in §7, and run Ed25519 verification. → `BAD_SIGNATURE`
8. **Arguments (optional).** If you have the arguments, `SHA-256(JCS(arguments))` MUST equal `argsHash`. → `ARGS_MISMATCH`
9. **Result (optional).** If you have the result, apply the `resultHash` rule from §6; the hash MUST equal `resultHash`. → `RESULT_MISMATCH`

Only after all applicable steps pass is the receipt valid. After that, apply your own policy, which is out of scope here: is this `policyHash` one you accept, is `issuedAt` recent enough for you, have you already seen this `receiptId`?

The failure codes are exactly those that the reference `verifyActionReceipt` returns: `INVALID_RECEIPT`, `INVALID_KEY`, `KEY_MISMATCH`, `BAD_SIGNATURE`, `ARGS_MISMATCH`, `RESULT_MISMATCH`.

## 9. Privacy guarantees

- **No raw arguments or results.** These appear only as SHA-256 digests (`argsHash`, `resultHash`). A secret the agent passed as an argument stays inside the preimage of `argsHash`; credentials that GateZero injects downstream never reach the agent or the receipt.
- **Scrubbed results.** `resultHash` commits to the *scrubbed* result. A credential echoed by a downstream server is removed before hashing and delivery.
- **The one plaintext exception is `compensationPlan.arguments`.** It holds the values needed to undo the call (e.g. `{"charge_id":"ch_1","amount":4000}`). The gateway seals a plan only if those values pass its redaction detectors and credential scrubbing **unchanged**; otherwise it withholds the plan and the receipt carries none. This guarantee is only as broad as the configured detectors.
- **Identifiers are plaintext by design.** `server`, `tool`, `matchedRuleId`, `approverId`, `declassifiedBy`, delegation principals, `accountability.owner`, `spend`, and the names and ids in `taintSources` all appear in the clear. Do not use personal data as principal or owner ids if receipts will be shared.
- **A hash is not encryption.** Anyone holding a receipt can confirm a *guess* of low-entropy arguments (e.g. `{"approve":true}`) by hashing it. The receipt reveals nothing about arguments the holder cannot guess.

## 10. Reference verification

**CLI** (bare receipt, or a whole `CallToolResult`; with a whole result, `resultHash` is checked too):

```bash
npx gatezero-core@0.3.3 verify-receipt --file tool-result.json --public-key gatezero-signing.pub \
  --args-json '{"amount":4000,"currency":"USD","customer":"cus_9"}'
```

**TypeScript / JavaScript**: `gatezero-core/verify` (zero network, never throws, constant-time hash comparison). Releases through 0.3.3 export the same function from `gatezero-core` (the `gatezero-core/verify` subpath re-export ships in the next release after 0.3.3).

```ts
import { readFileSync } from "node:fs";
import { verifyActionReceipt } from "gatezero-core/verify";

const result = JSON.parse(readFileSync("tool-result.json", "utf8")); // the CallToolResult you received
const verdict = verifyActionReceipt(result._meta?.gatezero?.receipt, {
  publicKeyPem: readFileSync("gatezero-signing.pub", "utf8"),
  expectedArgs: { amount: 4000, currency: "USD", customer: "cus_9" }, // what you believe was executed
  expectedResult: result, // _meta.gatezero is ignored, as in §6
});
if (!verdict.ok) throw new Error(`${verdict.code}: ${verdict.reason}`); // fail closed
```

**Python**: an independent implementation with no GateZero code (`pip install cryptography jsonschema`). It follows §8 step by step and verifies the test vector in §11:

```python
import base64, hashlib, hmac, json
import jsonschema
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"gatezero-receipt-v1\n"

def jcs(value) -> bytes:
    # JCS for receipt data (section 5); use an RFC 8785 library for arbitrary floats.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

def sha256_hex(value) -> str:
    return hashlib.sha256(jcs(value)).hexdigest()

def reject(code: str, why: str):
    raise ValueError(f"{code}: {why}")

def verify_receipt(receipt_json: str, public_key_pem: bytes, schema: dict, expected_args=None) -> dict:
    r = json.loads(receipt_json, object_pairs_hook=lambda pairs: dict(pairs) if len({k for k, _ in pairs}) == len(pairs) else reject("INVALID_RECEIPT", "duplicate member"))
    if not isinstance(r, dict) or r.get("receiptVersion") != "1.0":                               # steps 1-2
        reject("INVALID_RECEIPT", "not a v1 receipt")
    try:
        jsonschema.Draft202012Validator(schema).validate(r)                                         # step 3
    except jsonschema.ValidationError as e:
        reject("INVALID_RECEIPT", e.message)
    a, p, d = r.get("approval"), r.get("compensationPlan"), r.get("delegation")                     # step 4
    if a is not None and a["argsHash"] != r["argsHash"]: reject("INVALID_RECEIPT", "S1")
    if "declassifiedBy" in r and a["approverId"] != r["declassifiedBy"]: reject("INVALID_RECEIPT", "S2")
    if p is not None and p["server"] != r["server"]: reject("INVALID_RECEIPT", "S3")
    if p is not None and sha256_hex(p["arguments"]) != p["argumentsHash"]: reject("INVALID_RECEIPT", "S4")
    if d is not None and (d["chainPath"][0] != d["rootPrincipal"] or d["chainPath"][-1] != d["subject"]
                          or len(d["chainPath"]) != d["depth"] + 2): reject("INVALID_RECEIPT", "S5")
    if b"PRIVATE KEY" in public_key_pem: reject("INVALID_KEY", "refusing a private key")            # step 5
    key = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(key, Ed25519PublicKey): reject("INVALID_KEY", "not Ed25519")
    spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(spki).hexdigest()[:16] != r["keyId"]: reject("KEY_MISMATCH", "other key")      # step 6
    sig = base64.urlsafe_b64decode(r["signature"] + "==")                                           # step 7
    if len(sig) != 64 or base64.urlsafe_b64encode(sig).rstrip(b"=").decode() != r["signature"]:
        reject("BAD_SIGNATURE", "non-canonical encoding")
    try:
        key.verify(sig, DOMAIN + jcs({k: v for k, v in r.items() if k != "signature"}))
    except InvalidSignature:
        reject("BAD_SIGNATURE", "signature does not verify")
    if expected_args is not None and not hmac.compare_digest(sha256_hex(expected_args), r["argsHash"]):  # step 8
        reject("ARGS_MISMATCH", "arguments differ")
    return r
```

Go (`crypto/ed25519`, `crypto/x509.ParsePKIXPublicKey`) and Rust (`ed25519-dalek`) need nothing beyond their standard Ed25519 and SPKI support, plus a JCS serializer.

## 11. Test vector

The following is a real receipt, emitted by the production gateway pipeline for a budgeted, compensable `charge` call. The signing key was generated for this vector and then discarded. The contract test verifies this exact vector on every run. Implementations SHOULD reproduce `signingInputSha256` (the SHA-256 of the full signing message from §7) before checking the signature. `result` is the delivered result with `_meta.gatezero` already removed.

```json
{
  "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAc/yGcHAkqZrQq6Jiu0XYr5axwR5eeD6YPasbfZeocWg=\n-----END PUBLIC KEY-----\n",
  "receipt": {
    "receiptVersion": "1.0",
    "receiptId": "ea45cf90-5251-46f5-a3de-6b3e5b55baef",
    "requestId": "cf4f162b-1208-4354-886f-f77b584e8f00",
    "issuedAt": "2026-12-07T12:02:00.000Z",
    "server": "github",
    "tool": "charge",
    "argsHash": "0a79eece8eeb894b2e2d01069241fb022cc4c9ce89d649ce1534829a28dd3127",
    "resultHash": "71ed1604cdb351dad9f75c07eaf62e8e9c6878443406dc6b1d7ee6b29d93c9de",
    "isError": false,
    "policyHash": "fc57eae938d0716ff4ef873bf837945f6cbc32bfd8ceb613095e7d572875c3f7",
    "matchedRuleId": "charge",
    "effect": "allow",
    "spend": { "amountMinor": 4000, "currency": "USD" },
    "integrity": "trusted",
    "reversibility": "compensable",
    "accountability": { "owner": "payments-team", "liabilityCapMinor": 50000, "currency": "USD" },
    "compensationPlan": {
      "server": "github",
      "tool": "refund_charge",
      "arguments": { "amount": 4000, "charge_id": "ch_1" },
      "argumentsHash": "ee1ac563c5cc0148c706305e8958f43b018a3302f8500503cc12dce3276c4e48",
      "expiresAt": "2026-12-07T13:02:00.000Z"
    },
    "auditSeq": 4,
    "auditEntryHash": "f4b365e66a3d01750147989093ec777c1bd020fa690ebff431879ed8904ec8c5",
    "keyId": "dbfaf309783c18f8",
    "signature": "zmtG76mFsoQxNS0hL079wv9fwtKHfAR5_WO-iv7V2MF0vWwJOF9fhkX_jTg-Iev3E25AXqyizwUOoRBg8ELhDw"
  },
  "arguments": { "amount": 4000, "currency": "USD", "customer": "cus_9" },
  "result": {
    "content": [{ "type": "text", "text": "charged" }],
    "structuredContent": { "id": "ch_1", "status": "succeeded" }
  },
  "signingInputSha256": "3bae1da2a9b48b891f041c6d1358f40a803a328e8a502a59e1454e055ccb0003"
}
```

Changing any single character of the receipt (other than insignificant whitespace) MUST make verification fail.

## 12. Versioning

- **Strict v1 verifiers:** a v1 verifier accepts only `receiptVersion: "1.0"` with exactly the members in §3, and rejects anything else (fail closed).
- **Changes need a new version:** producers MUST NOT add members to `"1.0"` receipts. Any new member or changed meaning gets a new `receiptVersion`, which v1 verifiers reject until they are updated.
- **Older receipts:** `"1.0"` receipts from earlier GateZero releases may lack `integrity`, `taintSources`, `reversibility`, `accountability` or `compensationPlan`. They remain valid under this specification.

## 13. Security considerations

- **Not single-use:** a receipt states that a call happened; it is not a token you redeem. Counterparties that care about replay MUST track `receiptId`.
- **Gateway-asserted times:** `issuedAt`, `approvedAt` and `expiresAt` are asserted by the gateway (signed, but taken from its clocks).
- **Key management is out of band:** pin the gateway's public key or `keyId` through a channel you trust. A compromised signing key can mint arbitrary receipts, so rotate it and stop trusting the old `keyId`. This specification defines no discovery or revocation mechanism for receipt keys. (GateZero's `.well-known` registry in [verify.md](verify.md) is built for agent request keys.)
- **The audit link is checkable:** someone holding the gateway's signed audit log can check that `auditSeq` / `auditEntryHash` exist in the hash chain (`npx gatezero-core@0.3.3 verify-audit --file audit.jsonl --public-key gatezero-signing.pub`). That proves the receipt corresponds to a logged execution, not a fabricated one.
