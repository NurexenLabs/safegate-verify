# SafeGate CommerceProof - independent verifier

A single file, no dependencies, that checks a SafeGate signed commerce evidence
document **without trusting SafeGate**.

If someone hands you a SafeGate document, you should not have to ask us whether
it is real. You should be able to check it yourself, with a tool you have read,
against a key you fetched yourself. That is what this is for.

```
node verify.js document.json
```

Exit code is `0` only when every check passes, so it drops straight into CI.

**Scope.** This tool verifies one document type: a SafeGate signed commerce
evidence document, which declares itself as
`SAFEGATE_X402_SIGNED_COMMERCE_EVIDENCE_V1`. Those are the sealed documents
issued for a settled commerce transaction. SafeGate's other responses have their
own formats and their own contracts, and this tool does not cover them: handed
one, it says so and exits non-zero rather than guessing. If you are checking
something other than a signed commerce evidence document, this is not the right
tool and a failure here tells you nothing about that document.

---

## Read this part first: what this does not prove

This is the most important section in the file, so it comes before the
instructions rather than after them.

**This tool proves integrity, not identity, and not delivery.**

| Question | Answer |
|---|---|
| Have the sealed parts of the document been altered since signing? | This tool answers that. |
| Was it signed by the key SafeGate publishes? | This tool answers that. |
| Who actually holds that signing key? | **It cannot tell you.** A key is published by its owner. Fetching the key separately makes the signature independent of the document. It does not make it independent of SafeGate. |
| Did the merchant actually ship the goods? | **No.** Nobody checked. |
| Was the buyer happy? | **No.** Nobody asked. |

SafeGate says the same thing inside the document itself, and this tool refuses
to pass a document that does not:

```
assurance.level                   = "OBSERVED"
assurance.commerce_verified       = false
assurance.independently_validated = false
```

`OBSERVED` means one thing only: a payment was seen on chain, and the exact
bytes of what happened were recorded and sealed. It is a receipt with a seal on
it. It is not an opinion about the seller, and it is not an escrow.

Anyone who shows you a SafeGate document and calls it a guarantee of delivery is
misrepresenting it. The document says so in its own words, in a field this tool
checks for.

---

## What the seal covers, and what it does not

A seal over "the document" is a sloppy claim, so this tool does not make it. The
signature covers `signing_statement`. That statement commits to the payload by
hash, and the payload commits to the evidence result by hash. Everything that
hangs off that chain is sealed. Everything else is the server's framing around
it, and can be edited without breaking a single check.

So the tool prints the unsealed fields by name, with a reason, every run:

```
NOTE  no seal covers these fields, and nothing above checks them:
      capability         -  HTTP-shaped framing
      evidence_request   -  no request_id inside it, so nothing sealed to compare it to
      ok                 -  HTTP-shaped framing
      payment_context    -  HTTP-shaped framing
      status             -  HTTP-shaped framing
```

You should hear that from the tool rather than find out later. A verifier that
quietly implies more coverage than it has is worse than no verifier.

Everything else at the top level is tied to something sealed: `safegate_fee`,
`commerce_payment`, `assurance`, `request_id` and `third_party_evidence` are
each compared against their hash-bound originals.

### Claims with no bound counterpart

A few fields sit outside the seal but are not harmless, because a reader could
act on them. There is nothing sealed to compare them against, so each one is
checked against something the tool established for itself:

| Field | How it is checked |
|---|---|
| `commerce_proof.signer.scheme` | must agree with the key type the tool actually parsed |
| `commerce_proof.signer.trust` | pinned to `CRYPTOGRAPHIC_INTEGRITY_ONLY`, the only value that does not imply an audit nobody performed |
| `proof_verification.ok` | must agree with the signature result the tool measured |
| `proof_verification.signature_status` | same, in both directions: a document must not report a failure the tool did not find, and must certainly not claim `VERIFIED` when the signature does not verify |

That last row is the one worth dwelling on. Those are the fields a forger reaches
for once the sealed ones turn out to be immovable.

---

## Requirements

Node.js 14 or newer. Nothing else. No `npm install`, no lockfile, no
dependencies, nothing to audit but one file.

The registry step uses `node:https` rather than the global `fetch`, on purpose.
`fetch` keeps its connection pool alive after the response has been read, and on
Windows that pool plus an explicit process exit makes Node abort with a libuv
assertion *after* the verdict has already printed. A crash banner underneath a
PASS is the last thing a verification tool should show, and the exit code comes
out wrong, which breaks the one promise CI cares about. `node:https` also means
this file runs on older Node than `fetch` would allow.

---

## Usage

```bash
# full check: offline maths, then fetch the key registry yourself
node verify.js document.json

# offline only, no network at all
node verify.js document.json --no-registry

# fetch the key from somewhere you choose: your own mirror
node verify.js document.json --registry https://example.org/my-mirror.json

# or from a local copy of the registry file, for air-gapped checking
node verify.js document.json --registry ./safegate-keys.json

# show what a tampered document looks like
node verify.js document.json --demo

# prove the verifier rejects what it should
node test-negative.js
```

**No document to hand?** Two ways, and you do not have to trust either one to
use it.

A real document SafeGate publishes, so you can check something that was
actually issued:

```bash
# the document on its own
curl -s https://pay.safegatelabs.xyz/sample-commerceproof.json -o sample.json
node verify.js sample.json

# the same document wrapped as a request body, which is the shape an
# integrator sees. Both shapes are accepted.
curl -s https://pay.safegatelabs.xyz/sample-verify-request.json -o request.json
node verify.js request.json
```

Or no download at all: `node test-negative.js` builds a complete document from
scratch with a key it generates, so you can watch the verifier accept a good
one and reject a tampered one without needing anything from us.

**On wrappers.** A saved response is sometimes nested under `proof`, `yanit` or
`response`. One such wrapper is unwrapped and verified. More than one candidate
in the same file, or a wrapper with no `commerce_proof` inside it, is refused
with exit code 2 rather than resolved: if the tool chose for you, the verdict
would refer to a document you did not name and the output would not say which.

### Sample output

```
---------------------------------------------------------------------
 OFFLINE CHECKS  (no network, nothing trusted but mathematics)
---------------------------------------------------------------------
  PASS  document is a SafeGate signed commerce evidence
  PASS  every field of the document contract is present
  PASS  public key in the document parses
  PASS  key algorithm is Ed25519
  PASS  signer.scheme agrees with the key this tool actually parsed
  PASS  signer.trust claims no more than cryptographic integrity
  PASS  Ed25519 signature is valid over canonicalJson(signing_statement)
  PASS  signer.public_key_sha256 equals sha256 of the key's SPKI bytes
  PASS  signing_statement.payload_sha256 equals sha256(canonicalJson(payload))
  PASS  signing_statement.proof_id equals payload.proof_id
  PASS  signing_statement.key_id equals signer.key_id
  PASS  payload.execution.response_hash equals sha256(canonicalJson(evidence_result))
  PASS  top-level safegate_fee is identical to the hash-bound copy
  PASS  top-level commerce_payment is identical to the hash-bound copy
  PASS  top-level assurance is identical to the hash-bound copy
  PASS  top-level request_id matches the hash-bound request_id
  PASS  top-level third_party_evidence is identical to the hash-bound copy
  PASS  proof_verification reports the same key fingerprint
  PASS  proof_verification reports the same key_id
  PASS  proof_verification reports the same proof_id
  PASS  proof_verification repeats the bound assurance level
  PASS  proof_verification repeats the bound commerce_verified
  PASS  proof_verification repeats the bound independently_validated
  PASS  proof_verification agrees with the signature result measured here
  PASS  assurance level is OBSERVED, as published
  PASS  commerce_verified is false, as published
  PASS  independently_validated is false, as published
  PASS  the document states its own limitation in words
  NOTE  no seal covers these fields, and nothing above checks them:
        capability         -  HTTP-shaped framing
        evidence_request   -  no request_id inside it, so nothing sealed to compare it to
        ok                 -  HTTP-shaped framing
        payment_context    -  HTTP-shaped framing
        status             -  HTTP-shaped framing

---------------------------------------------------------------------
 REGISTRY CHECK  (the key, fetched from outside the document)
---------------------------------------------------------------------
  PASS  the key that signed this document is the key SafeGate publishes
        key_id   : safegate-colosseum-2026   status: active
        schema   : SAFEGATE_SIGNING_KEY_REGISTRY_V1

=====================================================================
 VERDICT
=====================================================================

  VERIFIED
```

---

## How the verification actually works

Four layers, each one checkable on its own.

### 1. The contract

Before anything is compared, every field the document is required to carry must
be present. A missing field is a failure, not a reason to skip a check.

That sounds pedantic until you see what it is for. See "Why every field is
mandatory" below.

### 2. The signature

Ed25519 over `canonicalJson(signing_statement)`.

`canonicalJson` is reproduced inside `verify.js`, byte for byte, in nine lines.
Object keys sorted, no whitespace, scalars through `JSON.stringify`. You do not
have to take our word for the serialisation format either: read it. If it
differed by a single character, no signature would ever verify.

### 3. The hash chain

The signed statement is small. The interesting data is bound to it by hash:

```
signing_statement.payload_sha256   = sha256(canonicalJson(payload))
payload.execution.response_hash    = sha256(canonicalJson(evidence_result))
```

So the fee, which is not a field inside the signed payload, is still
tamper-evident: it lives in `evidence_result`, and the hash of `evidence_result`
is inside the signed payload. Change the fee by one digit and the chain breaks.

The document also repeats a few blocks at the top level for convenience.
Convenience copies are where a forger would work, because they are the ones a
human reads. Each one is compared against its hash-bound original and must match
to the byte.

### 4. The key registry

This is the step that makes the whole thing worth running.

The document carries a copy of the public key. That proves nothing on its own:
whoever forged a document would also forge the key inside it. So the tool
ignores the embedded key as a source of authority and fetches the key
independently:

```
https://pay.safegatelabs.xyz/.well-known/safegate-keys.json
```

and compares `sha256(SPKI DER)` fingerprints. The registry location is also
published in SafeGate's x402 discovery document at
`https://pay.safegatelabs.xyz/.well-known/x402.json`, under `keys`, together
with the expected `publicKeySha256`. Pin that fingerprint
on your side, once, and you no longer depend on the registry being honest on any
later day.

Use `--registry` to point at your own mirror, or at a local file. **The whole
point of this step is that you decide where the key comes from.**

If the registry cannot be reached, the run is `INCOMPLETE` and exits `1`. It is
not reported as a pass. A forger who generates their own key produces a document
that sails through every offline check, and this is the step that catches it, so
skipping it by accident must not look like success. Skipping it on purpose has
its own flag.

---

## Why every field is mandatory

The contract step is the part most likely to look like bureaucracy, so it is
worth one paragraph.

A verifier written as "if the field is there, compare it" can be disarmed by
deletion. Remove the block a value is checked against, and the check for that
value does not fail. It simply stops existing, and the document goes through
with a smaller number of passes and the same banner at the bottom. The fields
most worth attacking are the convenience copies at the top of the document,
because those are the ones a human reads.

So absence is a failure here, not a reason to skip. **A check you can delete is
not a check.** If a document arrives without a required field, this tool names
the field and rejects the document, which is the correct outcome whichever
explanation is true: either the document was altered, or the issuer broke its
own contract and should hear about it.

Every case in that family is in `test-negative.js` by name.

## The tests

```bash
node test-negative.js
```

Generates an Ed25519 key, builds a complete document, signs it properly, and
confirms the verifier accepts it. Then runs **52 test scenarios**: 40 that must
be rejected, 9 that must be accepted, and 3 malformed inputs that must exit `2`.
Values edited, sections deleted, signature swapped for one made with a different
key, fingerprints crossed, claims raised to imply an audit nobody performed,
registry publishing the wrong fingerprint, registry listing a different key,
registry unreachable, a document of the wrong type, no argument at all.

No network, no real document, no real key, no dependencies. The key pair is
generated at run time and thrown away.

Proving a verifier says yes to a genuine document is the easy half, and the half
that flatters whoever wrote it. This file is the other half, and it is in the
repository rather than on somebody's laptop so you can run it yourself.

### The completeness scenario

One of the 52 is not like the others. Every case written by hand exists because
somebody thought of it, which is a method with an obvious ceiling. So one
scenario walks the entire document and requires every leaf field to fall into a
bucket somebody actually decided on: sealed by the signature or the hash chain,
compared wholesale against a hash-bound copy, checked individually against
something sealed or measured, or declared unsealed by the tool in its own
output. It reads that last list from the tool's output rather than from a copy
in the test, so the two cannot drift apart quietly.

If the document contract grows a field and nobody classifies it, that scenario
fails and names the field. A new field at the top level cannot hide either: the
tool lists any top-level key it does not cover, so an unclassified one appears
in the output by itself.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | every check passed |
| 1 | a check failed, or the registry step could not be completed |
| 2 | the document could not be read at all (missing file, not JSON, no argument) |

`--no-registry` reads `VERIFIED (offline only)` and exits `0`. That is
deliberate: offline integrity is a real result, and air-gapped checking is a
legitimate use. It answers a smaller question, and the person running it chose
to ask the smaller question. An unreachable registry is a different situation
and exits `1`.

---

## What SafeGate is

A post-payment verification layer. Something is paid for on chain, SafeGate
records exactly what happened, and seals the record so that any later edit to
the sealed parts is detectable. That last sentence is the whole product, and it
is what this tool lets you check for yourself rather than take on trust.

Note what is deliberately not claimed here: nothing in a single document proves
that only one document was ever issued for a given transaction. That is a
property of how the issuer behaves over time, not something a verifier holding
one file can establish, so this tool does not assert it and neither does this
README.

Built by [Nurexen Labs](https://safegatelabs.xyz), Istanbul, TÜRKİYE.

## Licence

MIT. Copy it, fork it, rewrite it in another language, run it against our
documents and tell us if you find a case where it passes something it should
not. That last one is the most useful thing you can do with it. See
[SECURITY.md](SECURITY.md).

---
---

# Türkçe

## SafeGate CommerceProof - bağımsız doğrulayıcı

Tek dosya, hiçbir bağımlılığı yok. Elindeki SafeGate imzalı ticaret belgesini
**SafeGate'e hiç güvenmeden** kontrol eder.

Biri sana bir SafeGate belgesi uzattığında, gerçek mi diye bize sormak zorunda
kalmamalısın. Okuduğun bir araçla, kendi indirdiğin bir anahtarla, kendin
kontrol edebilmelisin. Bu araç onun için.

```
node verify.js belge.json
```

Bütün kontroller geçerse çıkış kodu `0` olur, yani CI içine olduğu gibi girer.

**Kapsam.** Bu araç tek bir belge türünü doğrular: kendini
`SAFEGATE_X402_SIGNED_COMMERCE_EVIDENCE_V1` olarak tanıtan SafeGate imzalı
ticaret belgesi. Bunlar tamamlanmış bir ticaret işlemi için üretilen mühürlü
belgeler. SafeGate'in diğer cevaplarının kendi biçimleri ve kendi sözleşmeleri
var, bu araç onları kapsamıyor: eline öyle bir belge verilirse tahmin etmek
yerine durumu söyleyip sıfırdan farklı kod veriyor. İmzalı ticaret belgesi
dışında bir şeyi kontrol ediyorsan doğru araç bu değil ve buradaki bir hata o
belge hakkında hiçbir şey söylemez.

## Önce bunu oku: bu araç neyi kanıtlamaz

En önemli bölüm bu olduğu için talimatlardan önce koyduk.

**Bu araç bütünlüğü kanıtlar. Kimliği kanıtlamaz, teslimatı da kanıtlamaz.**

| Soru | Cevap |
|---|---|
| Belgenin mühürlü kısımları imzadan sonra değiştirilmiş mi? | Bu aracın cevapladığı soru. |
| SafeGate'in yayınladığı anahtarla mı imzalanmış? | Bu aracın cevapladığı soru. |
| O imza anahtarı gerçekte kimin elinde? | **Bunu söyleyemez.** Bir anahtarı sahibi yayınlar. Anahtarı ayrıca indirmek imzayı belgeden bağımsız yapar, SafeGate'ten bağımsız yapmaz. |
| Satıcı malı gerçekten gönderdi mi? | **Hayır.** Kimse kontrol etmedi. |
| Alıcı memnun kaldı mı? | **Hayır.** Kimse sormadı. |

SafeGate aynı şeyi belgenin kendi içinde de yazıyor ve bu araç bunu yazmayan bir
belgeyi geçirmiyor:

```
assurance.level                   = "OBSERVED"
assurance.commerce_verified       = false
assurance.independently_validated = false
```

`OBSERVED` tek bir şey demek: zincir üzerinde bir ödeme görüldü, ne olduğu
baytına kadar kaydedildi ve mühürlendi. Üzerinde mühür olan bir makbuz. Satıcı
hakkında bir görüş değil, emanet hesabı da değil.

Sana bir SafeGate belgesi gösterip "teslimat garantisi" diyen kişi belgeyi
yanlış tanıtıyor. Belge bunu kendi cümleleriyle yazıyor, bu araç da o cümlenin
yerinde olup olmadığını kontrol ediyor.

## Mühür neyi kapsıyor, neyi kapsamıyor

"Belge mühürlüdür" demek savruk bir iddia, o yüzden bu araç onu söylemiyor.
İmza `signing_statement` üzerinde. O bildirim payload'ı hash ile, payload da
sonuç belgesini hash ile bağlıyor. Bu zincire bağlı olan her şey mühürlü. Geri
kalan, etrafındaki sunucu çerçevesi ve tek bir kontrol bile kırılmadan
değiştirilebilir.

O yüzden araç mühürsüz alanları her çalıştırmada adıyla ve sebebiyle yazıyor:

```
NOTE  no seal covers these fields, and nothing above checks them:
      capability         -  HTTP-shaped framing
      evidence_request   -  no request_id inside it, so nothing sealed to compare it to
      ok                 -  HTTP-shaped framing
      payment_context    -  HTTP-shaped framing
      status             -  HTTP-shaped framing
```

Bunu sonradan keşfetmek yerine aracın kendisinden duyman lazım. Kapsadığından
fazlasını ima eden bir doğrulayıcı, hiç doğrulayıcı olmamasından kötüdür.

Üst seviyedeki diğer her şey mühürlü bir karşılığıyla eşleştiriliyor:
`safegate_fee`, `commerce_payment`, `assurance`, `request_id` ve
`third_party_evidence` hash'le bağlı asıllarıyla karşılaştırılıyor.

### Bağlı karşılığı olmayan iddialar

Birkaç alan mühürün dışında kalıyor ama zararsız değil, çünkü okuyan kişi
onlara göre hareket edebilir. Karşılaştırılacak mühürlü bir aslı olmadığı için
her biri, aracın kendi tespit ettiği bir şeyle karşılaştırılıyor:

| Alan | Nasıl kontrol ediliyor |
|---|---|
| `commerce_proof.signer.scheme` | aracın gerçekten ayrıştırdığı anahtar tipiyle uyuşmak zorunda |
| `commerce_proof.signer.trust` | `CRYPTOGRAPHIC_INTEGRITY_ONLY` değerine sabitlendi, yapılmamış bir denetimi ima etmeyen tek değer o |
| `proof_verification.ok` | aracın ölçtüğü imza sonucuyla uyuşmak zorunda |
| `proof_verification.signature_status` | aynısı, iki yönlü: belge, aracın bulmadığı bir hatayı bildirmemeli, ve imza doğrulanmıyorken kesinlikle `VERIFIED` diye yazmamalı |

Son satır üzerinde durmaya değer. Mühürlü alanların yerinden kıpırdamadığını
gören bir sahtecinin uzanacağı alanlar tam olarak bunlar.

## Gereksinim

Node.js 14 veya üstü. Başka hiçbir şey. `npm install` yok, bağımlılık yok,
inceleyeceğin tek şey bir dosya.

Kütük adımı bilerek global `fetch` yerine `node:https` kullanıyor. `fetch`
cevabı okuduktan sonra bağlantı havuzunu açık tutuyor ve Windows'ta o havuz artı
açık bir çıkış çağrısı, Node'u karar satırı yazıldıktan **sonra** libuv
hatasıyla çökertiyor. Bir doğrulama aracının PASS'ın altında çökme uyarısı
göstermesi olacak en kötü şey, üstüne çıkış kodu da yanlış çıkıyor ki CI'nın tek
umursadığı şey o. `node:https` ayrıca dosyanın daha eski Node sürümlerinde de
çalışmasını sağlıyor.

## Kullanım

```bash
# tam kontrol: önce çevrimdışı matematik, sonra anahtarı kendin indir
node verify.js belge.json

# sadece çevrimdışı, hiç ağa çıkmaz
node verify.js belge.json --no-registry

# anahtarı senin seçtiğin aynadan al
node verify.js belge.json --registry https://example.org/benim-aynam.json

# veya kütüğün yerel kopyasından, tamamen ağsız kontrol için
node verify.js belge.json --registry ./safegate-keys.json

# oynanmış bir belge nasıl görünür, göster
node verify.js belge.json --demo

# doğrulayıcının reddetmesi gerekeni reddettiğini kanıtla
node test-negative.js
```

**Elinde belge yok mu?** İki yol var, ve ikisini kullanmak için ikisine de
güvenmen gerekmiyor.

SafeGate'in yayınladığı gerçek bir belge, yani gerçekten düzenlenmiş bir şeyi
kontrol edebilirsin:

```bash
# belgenin kendisi
curl -s https://pay.safegatelabs.xyz/sample-commerceproof.json -o ornek.json
node verify.js ornek.json

# aynı belgenin istek gövdesi hali, entegre edenin gördüğü biçim.
# İki biçim de kabul edilir.
curl -s https://pay.safegatelabs.xyz/sample-verify-request.json -o istek.json
node verify.js istek.json
```

Ya da hiç indirmeden: `node test-negative.js` kendi ürettiği bir anahtarla
sıfırdan tam bir belge kuruyor, yani bizden hiçbir şey almadan doğrulayıcının
sağlam belgeyi kabul edip oynanmış belgeyi reddettiğini görebilirsin.

**Sarmal hakkında.** Kaydedilmiş bir cevap bazen `proof`, `yanit` veya
`response` altında duruyor. Böyle bir sarmal açılır ve içindeki belge
doğrulanır. Aynı dosyada birden fazla aday bulunması, ya da içinde
`commerce_proof` olmayan bir sarmal, çözülmez: 2 çıkış koduyla reddedilir.
Çünkü araç senin yerine seçerse, verdiği hüküm senin adını vermediğin bir
belgeye ait olur ve çıktıda hangisi olduğu yazmaz.

## Nasıl çalışıyor

Dört katman, her biri tek tek kontrol edilebilir.

**1. Sözleşme.** Hiçbir şey karşılaştırılmadan önce, belgenin taşımak zorunda
olduğu her alanın yerinde olması gerekiyor. Eksik alan bir hatadır, kontrolü
atlama sebebi değildir. Bunun neden önemli olduğu aşağıdaki "Her alan neden
zorunlu" bölümünde.

**2. İmza.** `canonicalJson(signing_statement)` üzerinde Ed25519.
`canonicalJson` fonksiyonu `verify.js` içinde baytına kadar aynı şekilde, dokuz
satırda duruyor. Anahtarlar sıralı, boşluk yok. Serileştirme formatı için de
bize güvenmek zorunda değilsin, oku. Bir karakter farklı olsa hiçbir imza
doğrulanmazdı.

**3. Hash zinciri.** İmzalanan bildirim küçük. Asıl veri ona hash ile bağlı:

```
signing_statement.payload_sha256   = sha256(canonicalJson(payload))
payload.execution.response_hash    = sha256(canonicalJson(evidence_result))
```

Yani ücret, imzalanan payload'ın içinde bir alan olmadığı halde yine
kurcalanırsa belli oluyor: ücret `evidence_result` içinde yaşıyor,
`evidence_result`'ın hash'i de imzalı payload'ın içinde. Ücretin bir hanesini
değiştir, zincir kopar.

Belge kolaylık olsun diye bazı blokları en üstte bir daha tekrarlıyor.
Sahtecinin çalışacağı yer tam olarak bu kopyalardır, çünkü insanın okuduğu kısım
onlar. Her biri hash'le bağlı aslıyla karşılaştırılıyor ve baytına kadar aynı
olmak zorunda.

**4. Anahtar kütüğü.** Bu aracı çalıştırmaya değer kılan adım bu.

Belge kendi içinde açık anahtarın bir kopyasını taşıyor. Bu tek başına hiçbir şey
kanıtlamaz: belgeyi uyduran kişi içindeki anahtarı da uydurur. O yüzden araç
belgedeki anahtarı yetki kaynağı saymıyor ve anahtarı ayrıca indiriyor:

```
https://pay.safegatelabs.xyz/.well-known/safegate-keys.json
```

sonra `sha256(SPKI DER)` parmak izlerini karşılaştırıyor. Kütüğün adresi
SafeGate'in x402 keşif belgesinde,
`https://pay.safegatelabs.xyz/.well-known/x402.json` içinde `keys` altında,
beklenen `publicKeySha256` ile birlikte yayınlanıyor. O parmak izini
kendi tarafında bir kez sabitlersen, sonraki günlerde kütüğün dürüst olmasına
bağımlı kalmazsın.

`--registry` ile kendi aynanı veya yerel bir dosyayı gösterebilirsin. **Bu
adımın bütün anlamı, anahtarın nereden geldiğine senin karar vermen.**

Kütüğe ulaşılamazsa sonuç `INCOMPLETE` olur ve çıkış kodu `1` verir. Başarı
sayılmaz. Kendi anahtarını üreten bir sahteci, bütün çevrimdışı kontrolleri
rahatça geçen bir belge üretir ve onu yakalayan adım tam olarak budur. Yani bu
adımın kazara atlanması başarı gibi görünmemeli. Bilerek atlamanın kendi bayrağı
var.

## Her alan neden zorunlu

Sözleşme adımı bürokrasi gibi görünmeye en yakın kısım, o yüzden bir paragraf
hak ediyor.

"Alan varsa karşılaştır" diye yazılmış bir doğrulayıcı, silme yoluyla etkisiz
hale getirilebilir. Bir değerin karşılaştırıldığı bloğu kaldır, o değer için
yapılan kontrol düşmez. Sadece var olmaktan çıkar ve belge daha az PASS ile,
altta aynı yazıyla geçer. Saldırmaya en değer alanlar belgenin üstündeki
kolaylık kopyalarıdır, çünkü insanın okuduğu kısım onlar.

Bu yüzden burada eksiklik bir hatadır, atlama sebebi değildir. **Silinebilen
kontrol, kontrol değildir.** Zorunlu alanlardan biri olmadan gelen bir belgeyi
bu araç, alanın adını söyleyerek reddeder. Hangi açıklama doğru olursa olsun
doğru sonuç budur: ya belge değiştirilmiştir, ya da belgeyi üreten taraf kendi
sözleşmesini bozmuştur ve bunu duyması gerekir.

Bu ailedeki her senaryo `test-negative.js` içinde adıyla duruyor.

## Testler

```bash
node test-negative.js
```

Bir Ed25519 anahtarı üretiyor, sıfırdan tam bir belge kuruyor, usulünce
imzalıyor ve doğrulayıcının kabul ettiğini doğruluyor. Sonra **52 test
senaryosu** çalıştırıyor: 40'ı reddedilmek zorunda, 9'u kabul edilmek zorunda,
3'ü bozuk girdi ve `2` koduyla çıkmak zorunda. Değerler değiştirilmiş, bölümler
silinmiş, imza başka anahtarla atılmış, parmak izleri çaprazlanmış, iddialar
yapılmamış bir denetimi ima edecek şekilde yükseltilmiş, kütük yanlış parmak izi
yayınlıyor, kütük başka anahtar listeliyor, kütüğe ulaşılamıyor, belge yanlış
türden, argüman hiç verilmemiş.

Ağ yok, gerçek belge yok, gerçek anahtar yok, bağımlılık yok. Anahtar çifti
çalışma anında üretiliyor ve atılıyor.

Bir doğrulayıcının gerçek belgeye evet dediğini kanıtlamak kolay yarısı, hem de
yazanın gururunu okşayan yarısı. Bu dosya diğer yarısı ve birinin dizüstünde
değil bu depoda, kendin çalıştırabilmen için.

### Tamlık senaryosu

52'den biri diğerlerine benzemiyor. Elle yazılan her senaryo birinin aklına
geldiği için var, ve bu yöntemin tavanı belli. O yüzden bir senaryo belgenin
tamamını dolaşıyor ve her yaprak alanın birinin gerçekten karar verdiği bir
kovaya düşmesini şart koşuyor: ya imza veya hash zinciri tarafından mühürlü, ya
hash'le bağlı kopyasıyla bütün olarak karşılaştırılmış, ya mühürlü veya ölçülmüş
bir şeye karşı tek tek kontrol edilmiş, ya da aracın kendi çıktısında mühürsüz
olduğu bildirilmiş. O son listeyi testin içindeki bir kopyadan değil aracın
çıktısından okuyor, ki ikisi sessizce birbirinden ayrılmasın.

Belge sözleşmesi bir alan kazanır ve kimse onu sınıflandırmazsa o senaryo düşüyor
ve alanın adını yazıyor. Üst seviyeye eklenen yeni bir alan da saklanamıyor:
araç kapsamadığı her üst seviye anahtarı listeliyor, yani sınıflandırılmamış bir
tanesi çıktıda kendiliğinden görünüyor.

## Çıkış kodları

| Kod | Anlamı |
|---|---|
| 0 | bütün kontroller geçti |
| 1 | bir kontrol düştü veya kütük adımı tamamlanamadı |
| 2 | belge hiç okunamadı (dosya yok, JSON değil, argüman verilmemiş) |

`--no-registry` sonucu `VERIFIED (offline only)` yazar ve `0` verir. Bu bilinçli:
çevrimdışı bütünlük gerçek bir sonuçtur ve ağsız kontrol meşru bir kullanımdır.
Daha küçük bir soruya cevap verir, ve o küçük soruyu soran kişi bilerek sormuştur.
Ulaşılamayan kütük başka bir durumdur ve `1` verir.

## SafeGate ne

Ödeme sonrası doğrulama katmanı. Zincir üzerinde bir şeyin parası ödenir,
SafeGate ne olduğunu olduğu gibi kaydeder ve kaydı sonradan değiştirilemeyecek
şekilde mühürler, yani mühürlü kısımlarda sonradan yapılan her değişiklik
belli olur. Ürünün tamamı o son cümle, ve bu araç o cümleyi güvenerek kabul
etmek yerine kendin kontrol etmen için var.

Burada bilerek iddia edilmeyen şeye dikkat: tek bir belge, o işlem için
yalnızca bir belge üretildiğini kanıtlamaz. Bu, belgeyi üretenin zaman içindeki
davranışıyla ilgili bir özellik, elinde tek dosya tutan bir doğrulayıcının
tespit edebileceği bir şey değil. O yüzden bu araç onu iddia etmiyor, bu README
de etmiyor.

[Nurexen Labs](https://safegatelabs.xyz) tarafından yapıldı. İstanbul, TÜRKİYE.

## Lisans

MIT. Kopyala, fork'la, başka dilde yeniden yaz, bizim belgelerimize karşı
çalıştır ve geçirmemesi gereken bir şeyi geçirdiği bir durum bulursan bize
söyle. Bu araçla yapabileceğin en faydalı şey o. Bkz. [SECURITY.md](SECURITY.md).
