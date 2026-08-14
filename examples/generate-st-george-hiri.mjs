import {
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  createHash,
} from "node:crypto";

const created = "2026-08-14T00:00:00Z";
const keyId = "key-1";
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const spki = publicKey.export({ type: "spki", format: "der" });
const rawPublicKey = new Uint8Array(spki.subarray(spki.length - 32));
if (rawPublicKey.length !== 32) throw new Error("Could not extract raw Ed25519 key");

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58Encode(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let value = 0n;
  for (const byte of bytes) value = value * 256n + BigInt(byte);
  let result = "";
  while (value > 0n) {
    result = base58Alphabet[Number(value % 58n)] + result;
    value /= 58n;
  }
  return "1".repeat(zeros) + result;
}

function base58Decode(value) {
  let number = 0n;
  for (const character of value) {
    const digit = base58Alphabet.indexOf(character);
    if (digit < 0) throw new Error(`Invalid base58 character: ${character}`);
    number = number * 58n + BigInt(digit);
  }

  let hex = number.toString(16);
  if (hex.length % 2 !== 0) hex = `0${hex}`;
  const decoded = number === 0n ? Buffer.alloc(0) : Buffer.from(hex, "hex");
  let leadingZeros = 0;
  while (value[leadingZeros] === "1") leadingZeros++;
  return Buffer.concat([Buffer.alloc(leadingZeros), decoded]);
}

function canonicalize(value) {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalize);
  const result = {};
  for (const key of Object.keys(value).sort()) result[key] = canonicalize(value[key]);
  return result;
}

function stableStringify(value) {
  return JSON.stringify(canonicalize(value));
}

function sha256(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function base64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

const authority = `key:ed25519:z${base58Encode(rawPublicKey)}`;
const directoryId = `hiri://${authority}/data/st-george-buffalo-directory`;
const keyDocumentId = `hiri://${authority}/key/main`;

function signatureFor(document, timestamp = created) {
  const signatureBytes = sign(
    null,
    Buffer.from(stableStringify(document)),
    privateKey,
  );
  return {
    type: "Ed25519Signature2020",
    canonicalization: "JCS",
    created: timestamp,
    verificationMethod: `${keyDocumentId}#${keyId}`,
    proofPurpose: "assertionMethod",
    proofValue: `z${base58Encode(signatureBytes)}`,
  };
}

const unsignedKeyDocument = {
  "@context": [
    "https://hiri-protocol.org/spec/v3.1",
    "https://w3id.org/security/v2",
  ],
  "@id": keyDocumentId,
  "@type": "hiri:KeyDocument",
  "hiri:version": "1",
  "hiri:authority": authority,
  "hiri:authorityType": "key",
  "hiri:activeKeys": [
    {
      "@id": `${keyDocumentId}#${keyId}`,
      "@type": "Ed25519VerificationKey2020",
      controller: keyDocumentId,
      publicKeyMultibase: `z${base58Encode(rawPublicKey)}`,
      purposes: ["assertionMethod"],
      validFrom: created,
    },
  ],
  "hiri:rotatedKeys": [],
  "hiri:revokedKeys": [],
  "hiri:policies": {
    gracePeriodAfterRotation: "P180D",
    minimumKeyValidity: "P365D",
  },
};

const signedKeyDocument = {
  ...unsignedKeyDocument,
  "hiri:signature": signatureFor(unsignedKeyDocument),
};
const keyDocumentBytes = Buffer.from(stableStringify(signedKeyDocument));
const keyDocumentHash = sha256(keyDocumentBytes);

const content = {
  "@context": {
    schema: "https://schema.org/",
    prov: "http://www.w3.org/ns/prov#",
    sample: "https://example.org/hiri/sample#",
  },
  "@id": `${directoryId}/content`,
  "@type": "schema:Dataset",
  "schema:name": "St. George Orthodox Church — public directory sample",
  "schema:description":
    "Demonstration HIRI directory compiled from public pages on stgeorgebuffalo.com. This sample is not an official statement or endorsement by the parish.",
  "schema:dateModified": "2026-08-14",
  "schema:isBasedOn": [
    "https://stgeorgebuffalo.com/",
    "https://stgeorgebuffalo.com/contact",
    "https://stgeorgebuffalo.com/calendar.html",
    "https://stgeorgebuffalo.com/stgeorgeorthodoxchurchbookstore",
  ],
  "sample:authorizationStatus":
    "Demonstration only. Cryptographically signed by a generated sample authority; not verified as an authorized parish publication.",
  "prov:generatedAtTime": created,
  "@graph": [
    {
      "@id": "https://stgeorgebuffalo.com/#organization",
      "@type": "schema:ReligiousOrganization",
      "schema:name": "St. George Orthodox Church",
      "schema:description":
        "A Pan-Orthodox, English-language parish serving Western New York, within the Diocese of New York and New Jersey of the Orthodox Church in America.",
      "schema:url": "https://stgeorgebuffalo.com/",
      "schema:email": "jvansuch@hotmail.com",
      "schema:telephone": "+1-716-875-4222",
      "schema:address": {
        "@type": "schema:PostalAddress",
        "schema:streetAddress": "2 Nottingham Terrace",
        "schema:addressLocality": "Buffalo",
        "schema:addressRegion": "NY",
        "schema:postalCode": "14216",
        "schema:addressCountry": "US",
      },
      "schema:areaServed": "Western New York",
      "schema:parentOrganization": {
        "@type": "schema:Organization",
        "schema:name": "Diocese of New York and New Jersey, Orthodox Church in America",
        "schema:url": "https://www.nynjoca.org/",
      },
      "schema:employee": { "@id": "https://stgeorgebuffalo.com/#jason-vansuch" },
      "schema:sameAs": [
        "https://www.youtube.com/@stgeorgeorthodoxchurchbuff3075",
      ],
      "schema:knowsAbout": [
        "Orthodox Christianity",
        "Divine Liturgy",
        "Christian education",
        "Parish community",
      ],
      "schema:event": [
        {
          "@type": "schema:Event",
          "schema:name": "Great Vespers",
          "schema:description": "Recurring Saturday evening service at 4:00 PM; confirm changes on the parish calendar.",
          "schema:eventSchedule": {
            "@type": "schema:Schedule",
            "schema:byDay": "https://schema.org/Saturday",
            "schema:startTime": "16:00:00",
          },
        },
        {
          "@type": "schema:Event",
          "schema:name": "Divine Liturgy",
          "schema:description": "Recurring Sunday morning service at 9:30 AM; Third and Sixth Hours begin at 9:10 AM. Confirm changes on the parish calendar.",
          "schema:eventSchedule": {
            "@type": "schema:Schedule",
            "schema:byDay": "https://schema.org/Sunday",
            "schema:startTime": "09:30:00",
          },
        },
      ],
      "sample:sourceReviewed": "2026-08-14",
      "sample:authorizationStatus": "Public-web sample; not parish-authorized",
    },
    {
      "@id": "https://stgeorgebuffalo.com/#jason-vansuch",
      "@type": "schema:Person",
      "schema:name": "V. Rev. Jason Vansuch",
      "schema:jobTitle": "Parish Priest",
      "schema:worksFor": { "@id": "https://stgeorgebuffalo.com/#organization" },
      "schema:affiliation": "St. George Orthodox Church",
      "schema:url": "https://stgeorgebuffalo.com/",
      "schema:address": {
        "@type": "schema:PostalAddress",
        "schema:addressLocality": "Buffalo",
        "schema:addressRegion": "NY",
        "schema:addressCountry": "US",
      },
      "sample:sourceReviewed": "2026-08-14",
      "sample:authorizationStatus": "Public-web sample; not individually authorized",
    },
    {
      "@id": "https://stgeorgebuffalo.com/#bookstore",
      "@type": "schema:Store",
      "schema:name": "St. George Orthodox Church Bookstore",
      "schema:description":
        "A parish bookstore offering books and materials about Orthodox Christianity, located in the Parish Fellowship Hall.",
      "schema:url": "https://stgeorgebuffalo.com/stgeorgeorthodoxchurchbookstore",
      "schema:email": "bookstore@stgeorgebuffalo.com",
      "schema:parentOrganization": { "@id": "https://stgeorgebuffalo.com/#organization" },
      "schema:address": {
        "@type": "schema:PostalAddress",
        "schema:streetAddress": "2 Nottingham Terrace",
        "schema:addressLocality": "Buffalo",
        "schema:addressRegion": "NY",
        "schema:postalCode": "14216",
        "schema:addressCountry": "US",
      },
      "schema:knowsAbout": ["Orthodox books", "Icons", "Prayer books"],
      "sample:sourceReviewed": "2026-08-14",
      "sample:authorizationStatus": "Public-web sample; not parish-authorized",
    },
  ],
};

const contentBytes = Buffer.from(stableStringify(content));
const contentHash = sha256(contentBytes);
const unsignedManifest = {
  "@context": [
    "https://hiri-protocol.org/spec/v3.1",
    "https://w3id.org/security/v2",
  ],
  "@id": directoryId,
  "@type": "hiri:ResolutionManifest",
  "hiri:version": "1",
  "hiri:branch": "main",
  "hiri:timing": { created },
  "hiri:content": {
    hash: contentHash,
    addressing: "raw-sha256",
    format: "application/ld+json",
    size: contentBytes.length,
    canonicalization: "JCS",
  },
  "hiri:semantics": {
    entailmentMode: "none",
    baseRegime: null,
    vocabularies: ["https://schema.org/", "http://www.w3.org/ns/prov#"],
  },
};

const signingBytes = Buffer.from(stableStringify(unsignedManifest));
const signedManifest = {
  ...unsignedManifest,
  "hiri:signature": signatureFor(unsignedManifest),
};

const manifestBytes = Buffer.from(stableStringify(signedManifest));
const manifestHash = sha256(manifestBytes);
const packageObject = {
  version: 1,
  authority,
  uri: directoryId,
  publicKey: base64url(rawPublicKey),
  entries: [
    { hash: manifestHash, data: base64url(manifestBytes) },
    { hash: contentHash, data: base64url(contentBytes) },
    { hash: keyDocumentHash, data: base64url(keyDocumentBytes) },
  ],
  keyDocumentHash,
  sampleNotice:
    "Demonstration only. The generated private key was discarded, and this package is not an official publication by St. George Orthodox Church.",
};

const importedPublicKey = createPublicKey({ key: spki, type: "spki", format: "der" });
const manifestSignatureBytes = Buffer.from(
  base58Decode(signedManifest["hiri:signature"].proofValue.slice(1)),
);
const keyDocumentSigningBytes = Buffer.from(stableStringify(unsignedKeyDocument));
const keyDocumentSignatureBytes = Buffer.from(
  base58Decode(signedKeyDocument["hiri:signature"].proofValue.slice(1)),
);
if (!verify(null, signingBytes, importedPublicKey, manifestSignatureBytes)) {
  throw new Error("Self-verification failed");
}
if (!verify(null, keyDocumentSigningBytes, importedPublicKey, keyDocumentSignatureBytes)) {
  throw new Error("Key Document self-verification failed");
}
if (
  sha256(contentBytes) !== contentHash ||
  sha256(manifestBytes) !== manifestHash ||
  sha256(keyDocumentBytes) !== keyDocumentHash
) {
  throw new Error("Hash self-verification failed");
}

process.stdout.write(`${JSON.stringify(packageObject, null, 2)}\n`);
