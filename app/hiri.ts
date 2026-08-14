import { hashes as ed25519Hashes, verify } from "@noble/ed25519";
import { sha256, sha512 } from "@noble/hashes/sha2.js";

ed25519Hashes.sha512 = sha512;

export interface HiriExportPackage {
  version: 1;
  authority: string;
  uri: string;
  publicKey: string;
  entries: Array<{ hash: string; data: string }>;
  privacyMode?: string;
  keyDocumentHash?: string;
}

export interface DirectoryRecord {
  id: string;
  name: string;
  type: string;
  description: string;
  location: string;
  affiliation: string;
  email: string;
  telephone: string;
  url: string;
  tags: string[];
  authorizationStatus?: string;
  sourceReviewed?: string;
  raw: Record<string, unknown>;
}

export interface VerificationReport {
  authority: string;
  publicKey: string;
  packageUri: string;
  manifestId: string;
  manifestHash: string;
  contentHash: string;
  signedAt: string;
  version: string;
  branch: string;
  chainDepth: number;
  manifestCount: number;
  entryCount: number;
  gateway: string;
  cached: boolean;
  keyDocumentHash?: string;
  keyDocumentVersion?: string;
  signingKeyId: string;
  signingKeyStatus: "active" | "rotated" | "revoked" | "direct";
  contentNotice: string;
  checks: string[];
}

export interface VerifiedDirectory {
  records: DirectoryRecord[];
  report: VerificationReport;
  content: unknown;
}

type HiriManifest = Record<string, unknown> & {
  "@id": string;
  "hiri:version": string;
  "hiri:branch": string;
  "hiri:timing": { created: string; expires?: string };
  "hiri:content": {
    hash: string;
    addressing: string;
    format: string;
    size: number;
    canonicalization: string;
  };
  "hiri:chain"?: {
    previous: string;
    previousBranch: string;
    genesisHash: string;
    depth: number;
  };
  "hiri:signature": {
    type: string;
    canonicalization: string;
    created: string;
    verificationMethod: string;
    proofPurpose: string;
    proofValue: string;
  };
};

type HiriSignature = HiriManifest["hiri:signature"];

type HiriKeyRegistration = Record<string, unknown> & {
  "@id": string;
  publicKeyMultibase: string;
  purposes?: string[];
  validFrom?: string;
  validUntil?: string;
  rotatedAt?: string;
  verifyUntil?: string;
  manifestsInvalidAfter?: string;
};

type HiriKeyDocument = Record<string, unknown> & {
  "@id": string;
  "@type": string | string[];
  "hiri:authority": string;
  "hiri:version": string;
  "hiri:activeKeys": HiriKeyRegistration[];
  "hiri:rotatedKeys": HiriKeyRegistration[];
  "hiri:revokedKeys": HiriKeyRegistration[];
  "hiri:policies"?: {
    gracePeriodAfterRotation?: string;
  };
  "hiri:signature": HiriSignature;
};

interface LifecycleKey {
  id: string;
  publicKey: Uint8Array;
  status: "active" | "rotated" | "revoked" | "direct";
  note?: string;
}

interface FetchedPackage {
  pkg: HiriExportPackage;
  text: string;
  gateway: string;
  cached: boolean;
  canonicalAddress: string;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const MAX_PACKAGE_BYTES = 10 * 1024 * 1024;
const GATEWAYS = [
  "https://dweb.link/ipfs/",
  "https://w3s.link/ipfs/",
  "https://ipfs.io/ipfs/",
];
const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalize);

  const source = value as Record<string, unknown>;
  const result: Record<string, unknown> = {};
  for (const key of Object.keys(source).sort()) {
    result[key] = canonicalize(source[key]);
  }
  return result;
}

function stableStringify(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hashBytes(bytes: Uint8Array): string {
  return `sha256:${bytesToHex(sha256(bytes))}`;
}

function base64urlDecode(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function base58Encode(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) leadingZeros++;

  let number = 0n;
  for (const byte of bytes) number = number * 256n + BigInt(byte);

  let encoded = "";
  while (number > 0n) {
    const remainder = Number(number % 58n);
    number /= 58n;
    encoded = BASE58_ALPHABET[remainder] + encoded;
  }
  return "1".repeat(leadingZeros) + encoded;
}

function base58Decode(value: string): Uint8Array {
  if (!value) return new Uint8Array();
  let leadingOnes = 0;
  while (leadingOnes < value.length && value[leadingOnes] === "1") leadingOnes++;

  let number = 0n;
  for (const character of value) {
    const index = BASE58_ALPHABET.indexOf(character);
    if (index === -1) throw new Error("The signature uses invalid base58 data.");
    number = number * 58n + BigInt(index);
  }

  const bytes: number[] = [];
  while (number > 0n) {
    bytes.unshift(Number(number & 255n));
    number >>= 8n;
  }
  return new Uint8Array([...new Array(leadingOnes).fill(0), ...bytes]);
}

function publicKeyFromMultibase(value: string): Uint8Array {
  if (!value.startsWith("z")) {
    throw new Error("A lifecycle public key is not base58btc multibase data.");
  }
  const key = base58Decode(value.slice(1));
  if (key.length !== 32) throw new Error("A lifecycle Ed25519 public key is not 32 bytes.");
  return key;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function hasJsonLdType(value: unknown, expected: string): boolean {
  if (!value || typeof value !== "object") return false;
  const type = (value as Record<string, unknown>)["@type"];
  return type === expected || (Array.isArray(type) && type.includes(expected));
}

function isExportPackage(value: unknown): value is HiriExportPackage {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<HiriExportPackage>;
  return (
    candidate.version === 1 &&
    typeof candidate.authority === "string" &&
    typeof candidate.uri === "string" &&
    typeof candidate.publicKey === "string" &&
    Array.isArray(candidate.entries) &&
    candidate.entries.length > 0 &&
    candidate.entries.every(
      (entry) =>
        entry && typeof entry.hash === "string" && typeof entry.data === "string",
    )
  );
}

export function normalizeIpfsAddress(input: string): string {
  let address = input.trim();
  if (!address) throw new Error("Add an IPFS CID or ipfs:// address.");

  try {
    if (/^https?:\/\//i.test(address)) {
      const url = new URL(address);
      const marker = "/ipfs/";
      const markerIndex = url.pathname.indexOf(marker);
      if (markerIndex === -1) {
        throw new Error("That gateway URL does not contain /ipfs/.");
      }
      address = url.pathname.slice(markerIndex + marker.length);
    }
  } catch (error) {
    if (error instanceof Error && error.message.includes("/ipfs/")) throw error;
    throw new Error("The IPFS address is not a valid URL.");
  }

  address = address
    .replace(/^#\/?/i, "")
    .replace(/^ipfs:\/\//i, "")
    .replace(/^\/?ipfs\//i, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");

  const parts = address.split("/");
  const cid = parts.shift() ?? "";
  if (!/^[A-Za-z0-9]+$/.test(cid) || cid.length < 20) {
    throw new Error("The CID does not look valid.");
  }
  for (const part of parts) {
    if (!part || part === "." || part === "..") {
      throw new Error("The path inside the IPFS package is not valid.");
    }
  }

  return [cid, ...parts].join("/");
}

function parsePackageText(text: string): HiriExportPackage | null {
  if (text.length > MAX_PACKAGE_BYTES) {
    throw new Error("The HIRI package is larger than the 10 MB browser limit.");
  }
  try {
    const parsed = JSON.parse(text) as unknown;
    return isExportPackage(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

async function fetchWithTimeout(url: string): Promise<Response> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 14_000);
  try {
    return await fetch(url, {
      headers: { Accept: "application/json, application/ld+json" },
      signal: controller.signal,
      cache: "force-cache",
    });
  } finally {
    window.clearTimeout(timer);
  }
}

async function fetchPackage(address: string): Promise<FetchedPackage> {
  const normalized = normalizeIpfsAddress(address);
  const cacheKey = `hiri-directory:${normalized}`;
  const hasPath = normalized.includes("/");
  const targets = hasPath
    ? [normalized]
    : [normalized, `${normalized}/hiri-package.json`, `${normalized}/package.json`];
  let lastError = "The package could not be reached through an IPFS gateway.";

  for (const gateway of GATEWAYS) {
    for (const target of targets) {
      try {
        const response = await fetchWithTimeout(`${gateway}${target}`);
        if (!response.ok) {
          lastError = `Gateway returned ${response.status}.`;
          continue;
        }
        const declaredSize = Number(response.headers.get("content-length") ?? "0");
        if (declaredSize > MAX_PACKAGE_BYTES) {
          throw new Error("The HIRI package is larger than the 10 MB browser limit.");
        }
        const text = await response.text();
        const pkg = parsePackageText(text);
        if (!pkg) {
          lastError = "The CID resolved, but it was not a HIRI Export Package v1.";
          continue;
        }
        try {
          localStorage.setItem(cacheKey, text);
        } catch {
          // Cache is a convenience; verification does not depend on it.
        }
        return {
          pkg,
          text,
          gateway: new URL(gateway).hostname,
          cached: false,
          canonicalAddress: target,
        };
      } catch (error) {
        lastError = error instanceof Error ? error.message : lastError;
      }
    }
  }

  try {
    const cachedText = localStorage.getItem(cacheKey);
    if (cachedText) {
      const pkg = parsePackageText(cachedText);
      if (pkg) {
        return {
          pkg,
          text: cachedText,
          gateway: "local browser cache",
          cached: true,
          canonicalAddress: normalized,
        };
      }
    }
  } catch {
    // Fall through to the network error.
  }

  throw new Error(lastError);
}

function isManifest(value: unknown): value is HiriManifest {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<HiriManifest>;
  return Boolean(
    hasJsonLdType(candidate, "hiri:ResolutionManifest") &&
      candidate["@id"] &&
      candidate["hiri:version"] &&
      candidate["hiri:content"] &&
      candidate["hiri:signature"],
  );
}

function isKeyDocument(value: unknown): value is HiriKeyDocument {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<HiriKeyDocument>;
  return Boolean(
    hasJsonLdType(candidate, "hiri:KeyDocument") &&
      candidate["@id"] &&
      candidate["hiri:authority"] &&
      candidate["hiri:version"] &&
      Array.isArray(candidate["hiri:activeKeys"]) &&
      Array.isArray(candidate["hiri:rotatedKeys"]) &&
      Array.isArray(candidate["hiri:revokedKeys"]) &&
      candidate["hiri:signature"],
  );
}

function asVersion(value: string): bigint {
  if (!/^\d+$/.test(value)) throw new Error(`Invalid HIRI version: ${value}`);
  return BigInt(value);
}

async function verifyManifestSignature(
  manifest: HiriManifest,
  publicKey: Uint8Array,
  authority: string,
): Promise<void> {
  const signature = manifest["hiri:signature"];
  const content = manifest["hiri:content"];
  if (signature.canonicalization !== content.canonicalization) {
    throw new Error("The manifest violates HIRI profile symmetry.");
  }
  if (signature.canonicalization !== "JCS") {
    throw new Error(
      `This reader currently verifies JCS manifests; ${signature.canonicalization} needs a pinned JSON-LD document loader.`,
    );
  }
  if (signature.type !== "Ed25519Signature2020") {
    throw new Error(`Unsupported signature type: ${signature.type}`);
  }
  if (!manifest["@id"].startsWith(`hiri://${authority}/`)) {
    throw new Error("The manifest identity does not belong to the package authority.");
  }
  if (!signature.verificationMethod.startsWith(`hiri://${authority}/`)) {
    throw new Error("The signing key is not controlled by the package authority.");
  }

  const unsigned = structuredClone(manifest) as Record<string, unknown>;
  delete unsigned["hiri:signature"];
  const message = textEncoder.encode(stableStringify(unsigned));
  const proof = signature.proofValue.startsWith("z")
    ? signature.proofValue.slice(1)
    : signature.proofValue;
  const valid = verify(base58Decode(proof), message, publicKey);
  if (!valid) throw new Error(`Signature verification failed for version ${manifest["hiri:version"]}.`);
}

async function verifyKeyDocument(
  document: HiriKeyDocument,
  genesisPublicKey: Uint8Array,
  authority: string,
): Promise<void> {
  const expectedId = `hiri://${authority}/key/main`;
  if (document["@id"] !== expectedId || document["hiri:authority"] !== authority) {
    throw new Error("The Key Document does not belong to the package authority.");
  }
  if (document["hiri:version"] !== "1") {
    throw new Error(
      "This package needs a Key Document history. This browser reader currently accepts an authority-anchored version 1 Key Document.",
    );
  }

  const signature = document["hiri:signature"];
  if (signature.type !== "Ed25519Signature2020" || signature.canonicalization !== "JCS") {
    throw new Error("The Key Document does not use the supported Ed25519/JCS proof profile.");
  }
  if (!signature.verificationMethod.startsWith(`${expectedId}#`)) {
    throw new Error("The Key Document signature names a key outside this authority.");
  }

  const signer = document["hiri:activeKeys"].find(
    (key) => key["@id"] === signature.verificationMethod,
  );
  if (!signer) throw new Error("KEY_UNKNOWN: The Key Document signing key is not active.");
  const registeredKey = publicKeyFromMultibase(signer.publicKeyMultibase);
  if (!bytesEqual(registeredKey, genesisPublicKey)) {
    throw new Error("The genesis Key Document does not register the authority public key.");
  }
  if (signer.purposes && !signer.purposes.includes(signature.proofPurpose)) {
    throw new Error("The Key Document signing key lacks the required proof purpose.");
  }

  const unsigned = structuredClone(document) as Record<string, unknown>;
  delete unsigned["hiri:signature"];
  const proof = signature.proofValue.startsWith("z")
    ? signature.proofValue.slice(1)
    : signature.proofValue;
  const valid = verify(
    base58Decode(proof),
    textEncoder.encode(stableStringify(unsigned)),
    genesisPublicKey,
  );
  if (!valid) throw new Error("The Key Document signature is invalid.");
}

function parseInstant(value: string | undefined, label: string): number | null {
  if (!value) return null;
  const instant = Date.parse(value);
  if (!Number.isFinite(instant)) throw new Error(`${label} is not a valid timestamp.`);
  return instant;
}

function durationMilliseconds(value: string | undefined): number | null {
  if (!value) return null;
  const match = value.match(
    /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/,
  );
  if (!match) throw new Error(`Unsupported HIRI lifecycle duration: ${value}`);
  const [, days = "0", hours = "0", minutes = "0", seconds = "0"] = match;
  return (
    Number(days) * 86_400_000 +
    Number(hours) * 3_600_000 +
    Number(minutes) * 60_000 +
    Number(seconds) * 1_000
  );
}

function ensureProofPurpose(key: HiriKeyRegistration, signature: HiriSignature): void {
  if (key.purposes && !key.purposes.includes(signature.proofPurpose)) {
    throw new Error(`Signing key ${key["@id"]} lacks proof purpose ${signature.proofPurpose}.`);
  }
}

function resolveLifecycleKey(
  document: HiriKeyDocument,
  signature: HiriSignature,
  manifestCreated: string,
): LifecycleKey {
  const keyId = signature.verificationMethod;
  const signedAt = parseInstant(manifestCreated, "Manifest creation time")!;
  const active = document["hiri:activeKeys"].find((key) => key["@id"] === keyId);
  if (active) {
    ensureProofPurpose(active, signature);
    const validFrom = parseInstant(active.validFrom, "Key validFrom");
    const validUntil = parseInstant(active.validUntil, "Key validUntil");
    if (validFrom !== null && signedAt < validFrom) {
      throw new Error("KEY_NOT_YET_VALID: The manifest predates its signing key.");
    }
    if (validUntil !== null && signedAt >= validUntil) {
      throw new Error("KEY_EXPIRED: The signing key had expired when the manifest was created.");
    }
    return {
      id: keyId,
      publicKey: publicKeyFromMultibase(active.publicKeyMultibase),
      status: "active",
    };
  }

  const rotated = document["hiri:rotatedKeys"].find((key) => key["@id"] === keyId);
  if (rotated) {
    ensureProofPurpose(rotated, signature);
    const explicitDeadline = parseInstant(rotated.verifyUntil, "Rotated key verifyUntil");
    const rotatedAt = parseInstant(rotated.rotatedAt, "Key rotatedAt");
    const grace = durationMilliseconds(document["hiri:policies"]?.gracePeriodAfterRotation);
    const graceDeadline = rotatedAt !== null && grace !== null ? rotatedAt + grace : null;
    const deadlines = [explicitDeadline, graceDeadline].filter(
      (deadline): deadline is number => deadline !== null,
    );
    if (deadlines.length === 0) {
      throw new Error("KEY_EXPIRED: The rotated signing key has no verification deadline.");
    }
    if (signedAt >= Math.min(...deadlines)) {
      throw new Error("KEY_EXPIRED: The rotated signing key was outside its verification window.");
    }
    return {
      id: keyId,
      publicKey: publicKeyFromMultibase(rotated.publicKeyMultibase),
      status: "rotated",
      note: "Historical manifest accepted within the rotated key verification window",
    };
  }

  const revoked = document["hiri:revokedKeys"].find((key) => key["@id"] === keyId);
  if (revoked) {
    ensureProofPurpose(revoked, signature);
    const invalidAfter = parseInstant(
      revoked.manifestsInvalidAfter,
      "Revoked key manifestsInvalidAfter",
    );
    if (invalidAfter === null || signedAt >= invalidAfter) {
      throw new Error("KEY_REVOKED: The signing key was revoked for this manifest.");
    }
    return {
      id: keyId,
      publicKey: publicKeyFromMultibase(revoked.publicKeyMultibase),
      status: "revoked",
      note: "Historical manifest predates the key revocation cutoff",
    };
  }

  throw new Error(`KEY_UNKNOWN: Key lifecycle verification failed for ${keyId}.`);
}

function verifyChain(
  head: HiriManifest,
  manifestByHash: Map<string, HiriManifest>,
): number {
  let current = head;
  let depth = 1;
  const seen = new Set<string>();

  while (current["hiri:chain"]) {
    const chain = current["hiri:chain"];
    if (seen.has(chain.previous)) throw new Error("The HIRI chain contains a cycle.");
    seen.add(chain.previous);

    const previous = manifestByHash.get(chain.previous);
    if (!previous) throw new Error("A previous manifest is missing from the package.");
    const computedPreviousHash = hashBytes(
      textEncoder.encode(stableStringify(previous)),
    );
    if (computedPreviousHash !== chain.previous) {
      throw new Error("A chain link does not match the previous signed manifest.");
    }
    if (previous["@id"] !== current["@id"]) {
      throw new Error("The HIRI chain changes identity between versions.");
    }
    if (asVersion(current["hiri:version"]) <= asVersion(previous["hiri:version"])) {
      throw new Error("HIRI versions are not monotonically increasing.");
    }
    if (chain.previousBranch !== previous["hiri:branch"]) {
      throw new Error("A HIRI chain link changes branch unexpectedly.");
    }

    const previousChain = previous["hiri:chain"];
    const expectedDepth = (previousChain?.depth ?? 1) + 1;
    if (chain.depth !== expectedDepth) {
      throw new Error("A HIRI chain depth is inconsistent.");
    }
    const expectedGenesis = previousChain?.genesisHash ?? computedPreviousHash;
    if (chain.genesisHash !== expectedGenesis) {
      throw new Error("The HIRI genesis hash changed inside the chain.");
    }
    current = previous;
    depth++;
  }
  return depth;
}

function unwrapValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(unwrapValue);
  if (value && typeof value === "object" && "@value" in value) {
    return (value as Record<string, unknown>)["@value"];
  }
  return value;
}

function pick(record: Record<string, unknown>, keys: string[]): unknown {
  for (const key of keys) {
    if (record[key] !== undefined && record[key] !== null) return unwrapValue(record[key]);
  }
  return undefined;
}

function textValue(value: unknown): string {
  if (value === undefined || value === null) return "";
  if (Array.isArray(value)) return value.map(textValue).filter(Boolean).join(", ");
  if (typeof value === "object") {
    const object = value as Record<string, unknown>;
    return textValue(
      object.name ??
        object["schema:name"] ??
        object["http://schema.org/name"] ??
        object["@id"] ??
        object["@value"],
    );
  }
  return String(value);
}

function locationValue(record: Record<string, unknown>): string {
  const direct = pick(record, [
    "location",
    "schema:location",
    "http://schema.org/location",
    "homeLocation",
  ]);
  if (typeof direct === "string") return direct;

  const address = pick(record, [
    "address",
    "schema:address",
    "http://schema.org/address",
  ]);
  if (typeof address === "string") return address;
  if (address && typeof address === "object") {
    const object = address as Record<string, unknown>;
    return [
      textValue(pick(object, ["addressLocality", "schema:addressLocality"])),
      textValue(pick(object, ["addressRegion", "schema:addressRegion"])),
      textValue(pick(object, ["addressCountry", "schema:addressCountry"])),
    ]
      .filter(Boolean)
      .join(", ");
  }
  return "Location not declared";
}

function compactType(value: unknown): string {
  const type = textValue(value).split(",")[0]?.trim() || "Entity";
  const compact = type.split(/[\/#:]/).filter(Boolean).pop() ?? type;
  return compact.replace(/([a-z])([A-Z])/g, "$1 $2");
}

function candidatesFromContent(content: unknown): Record<string, unknown>[] {
  if (Array.isArray(content)) {
    return content.filter(
      (item): item is Record<string, unknown> => Boolean(item && typeof item === "object"),
    );
  }
  if (!content || typeof content !== "object") return [];
  const root = content as Record<string, unknown>;
  const pools = [
    root["@graph"],
    root.entries,
    root.items,
    root.itemListElement,
    root.members,
    root.member,
  ];
  for (const pool of pools) {
    if (Array.isArray(pool)) {
      return pool
        .map((item) => {
          if (!item || typeof item !== "object") return null;
          const object = item as Record<string, unknown>;
          const nested = object.item;
          return nested && typeof nested === "object"
            ? (nested as Record<string, unknown>)
            : object;
        })
        .filter((item): item is Record<string, unknown> => Boolean(item));
    }
  }
  return [root];
}

export function extractDirectoryRecords(content: unknown): DirectoryRecord[] {
  return candidatesFromContent(content)
    .map((record, index): DirectoryRecord | null => {
      const name = textValue(
        pick(record, ["name", "schema:name", "http://schema.org/name", "label", "rdfs:label"]),
      );
      if (!name) return null;
      const rawTags = pick(record, [
        "knowsAbout",
        "schema:knowsAbout",
        "keywords",
        "expertise",
        "category",
      ]);
      const tags = (Array.isArray(rawTags) ? rawTags : String(rawTags ?? "").split(","))
        .map(textValue)
        .map((tag) => tag.trim())
        .filter(Boolean)
        .slice(0, 6);

      return {
        id: textValue(record["@id"]) || `directory-entry-${index + 1}`,
        name,
        type: compactType(record["@type"] ?? record.type),
        description: textValue(
          pick(record, ["description", "schema:description", "http://schema.org/description"]),
        ),
        location: locationValue(record),
        affiliation: textValue(
          pick(record, ["affiliation", "schema:affiliation", "worksFor", "memberOf"]),
        ),
        email: textValue(pick(record, ["email", "schema:email", "http://schema.org/email"])),
        telephone: textValue(pick(record, ["telephone", "schema:telephone"])),
        url: textValue(pick(record, ["url", "schema:url", "sameAs", "homepage"])),
        tags,
        authorizationStatus: textValue(
          pick(record, ["sample:authorizationStatus", "authorizationStatus"]),
        ),
        sourceReviewed: textValue(pick(record, ["sample:sourceReviewed", "sourceReviewed"])),
        raw: record,
      };
    })
    .filter((record): record is DirectoryRecord => Boolean(record));
}

export async function verifyExportPackage(
  pkg: HiriExportPackage,
  source: Pick<FetchedPackage, "gateway" | "cached" | "canonicalAddress"> = {
    gateway: "local verification",
    cached: false,
    canonicalAddress: "package",
  },
): Promise<VerifiedDirectory> {
  const publicKey = base64urlDecode(pkg.publicKey);
  if (publicKey.length !== 32) throw new Error("The package public key is not 32 bytes.");
  const derivedAuthority = `key:ed25519:z${base58Encode(publicKey)}`;
  if (derivedAuthority !== pkg.authority) {
    throw new Error("The package authority was not derived from its public key.");
  }

  const entryBytes = new Map<string, Uint8Array>();
  const manifestByHash = new Map<string, HiriManifest>();
  const parsedEntries = new Map<string, unknown>();
  for (const entry of pkg.entries) {
    if (entryBytes.has(entry.hash)) throw new Error(`Duplicate package entry: ${entry.hash}`);
    if (!entry.hash.startsWith("sha256:")) {
      throw new Error(`Unsupported entry address: ${entry.hash}. This reader accepts raw-sha256 packages.`);
    }
    const bytes = base64urlDecode(entry.data);
    if (hashBytes(bytes) !== entry.hash) {
      throw new Error(`Integrity check failed for ${entry.hash.slice(0, 24)}…`);
    }
    entryBytes.set(entry.hash, bytes);
    try {
      const parsed = JSON.parse(textDecoder.decode(bytes)) as unknown;
      parsedEntries.set(entry.hash, parsed);
      if (isManifest(parsed)) manifestByHash.set(entry.hash, parsed);
    } catch {
      // Binary content is allowed; the head manifest decides how to display it.
    }
  }

  if (manifestByHash.size === 0) throw new Error("The package contains no signed HIRI manifest.");
  let keyDocument: HiriKeyDocument | null = null;
  if (pkg.keyDocumentHash) {
    if (!entryBytes.has(pkg.keyDocumentHash)) {
      throw new Error("The package Key Document entry is missing.");
    }
    const candidate = parsedEntries.get(pkg.keyDocumentHash);
    if (!isKeyDocument(candidate)) {
      throw new Error("The lifecycle entry is not a HIRI Key Document.");
    }
    keyDocument = candidate;
    await verifyKeyDocument(keyDocument, publicKey, pkg.authority);
  }

  const manifests = Array.from(manifestByHash.entries()).sort(([, left], [, right]) =>
    asVersion(left["hiri:version"]) < asVersion(right["hiri:version"]) ? -1 : 1,
  );
  const lifecycleKeys: LifecycleKey[] = [];
  for (const [, manifest] of manifests) {
    const lifecycleKey = keyDocument
      ? resolveLifecycleKey(
          keyDocument,
          manifest["hiri:signature"],
          manifest["hiri:timing"].created || manifest["hiri:signature"].created,
        )
      : {
          id: manifest["hiri:signature"].verificationMethod,
          publicKey,
          status: "direct" as const,
        };
    lifecycleKeys.push(lifecycleKey);
    await verifyManifestSignature(manifest, lifecycleKey.publicKey, pkg.authority);
    const contentBytes = entryBytes.get(manifest["hiri:content"].hash);
    if (!contentBytes) {
      throw new Error(`Content for version ${manifest["hiri:version"]} is missing.`);
    }
    if (contentBytes.length !== manifest["hiri:content"].size) {
      throw new Error(`Content size does not match version ${manifest["hiri:version"]}.`);
    }
  }

  const [headHash, head] = manifests[manifests.length - 1];
  if (pkg.uri !== head["@id"]) {
    throw new Error("The export package URI does not match its current manifest identity.");
  }
  const chainDepth = verifyChain(head, manifestByHash);
  const contentBytes = entryBytes.get(head["hiri:content"].hash)!;
  if (!head["hiri:content"].format.includes("json")) {
    throw new Error(`The directory content is ${head["hiri:content"].format}, not JSON-LD.`);
  }
  let content: unknown;
  try {
    content = JSON.parse(textDecoder.decode(contentBytes));
  } catch {
    throw new Error("The verified directory content is not valid JSON.");
  }
  const records = extractDirectoryRecords(content);
  if (records.length === 0) {
    throw new Error("The package verified, but its current content has no named directory entries.");
  }

  const headLifecycle = lifecycleKeys[lifecycleKeys.length - 1];
  const contentRoot = content as Record<string, unknown>;
  const contentNotice = textValue(
    contentRoot?.["sample:authorizationStatus"] ??
      contentRoot?.["authorizationStatus"] ??
      contentRoot?.["schema:description"],
  );
  const lifecycleNotes = Array.from(
    new Set(lifecycleKeys.map((key) => key.note).filter((note): note is string => Boolean(note))),
  );

  return {
    records,
    content,
    report: {
      authority: pkg.authority,
      publicKey: pkg.publicKey,
      packageUri: `ipfs://${source.canonicalAddress}`,
      manifestId: head["@id"],
      manifestHash: headHash,
      contentHash: head["hiri:content"].hash,
      signedAt: head["hiri:signature"].created || head["hiri:timing"].created,
      version: head["hiri:version"],
      branch: head["hiri:branch"],
      chainDepth,
      manifestCount: manifests.length,
      entryCount: pkg.entries.length,
      gateway: source.gateway,
      cached: source.cached,
      keyDocumentHash: pkg.keyDocumentHash,
      keyDocumentVersion: keyDocument?.["hiri:version"],
      signingKeyId: headLifecycle.id,
      signingKeyStatus: headLifecycle.status,
      contentNotice,
      checks: [
        "Authority derived from Ed25519 public key",
        `${pkg.entries.length} package entry hashes match`,
        ...(keyDocument
          ? [
              `Key Document v${keyDocument["hiri:version"]} signature valid`,
              `Signing key is ${headLifecycle.status} and authorized for assertionMethod`,
            ]
          : ["Manifest key matches the self-certifying authority key"]),
        `${manifests.length} Ed25519 manifest signature${manifests.length === 1 ? "" : "s"} valid`,
        `Version chain valid to genesis (${chainDepth} deep)`,
        "Current directory content hash and size match",
        ...lifecycleNotes,
      ],
    },
  };
}

export async function loadVerifiedDirectory(address: string): Promise<VerifiedDirectory> {
  const fetched = await fetchPackage(address);
  return verifyExportPackage(fetched.pkg, fetched);
}
